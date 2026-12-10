using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Echoes.Helpers;
using System;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;

namespace Echoes.ViewModels;

/// <summary>
/// Droplets: the account's droplet list, the selected droplet's details (addresses with copy, size, region, image, VPC,
/// tags) and its power actions. Power on, shutdown and reboot run at once (shutdown and reboot ask the operating system,
/// which may ignore it); power off and power cycle cut the power and ask first. A running action shows until
/// DigitalOcean says it ended (it gives no percentage), then the droplet is read again. Creating and destroying droplets
/// stays in the control panel.
/// </summary>
public partial class DigitalOceanViewModel
{
    public ObservableCollection<DoDroplet> Droplets { get; } = new();
    public ObservableCollection<HzField> DropletFields { get; } = new();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDroplet))]
    private DoDroplet? _selectedDroplet;
    [ObservableProperty] private bool _isLoadingDroplets;
    [ObservableProperty] private string _dropletCountText = string.Empty;
    [ObservableProperty] private string _dropletsEmptyText = string.Empty;
    [ObservableProperty] private bool _showDropletsEmpty;

    /// <summary>A hard power action (power off, power cycle) waits for this confirmation: "power_off" or
    /// "power_cycle".</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsConfirmingHard), nameof(ConfirmHardText), nameof(ConfirmHardButton))]
    private string _confirmHard = string.Empty;

    /// <summary>A power action is running on the selected droplet.</summary>
    [ObservableProperty] private bool _isPowerRunning;
    [ObservableProperty] private string _powerText = string.Empty;

    /// <summary>Phones: the selected droplet's details are shown in place of the list (a tap opens them).</summary>
    [ObservableProperty] private bool _dropletDetailOpen;

    public bool HasDroplet => SelectedDroplet != null;
    public bool IsConfirmingHard => ConfirmHard.Length > 0;
    public string ConfirmHardButton => ConfirmHard == "power_cycle" ? "Power cycle" : "Power off";
    public string ConfirmHardText => ConfirmHard switch
    {
        "power_off" => $"Power off {SelectedDroplet?.Name}? This cuts the power at once, like pulling the plug: unsaved data can be lost.",
        "power_cycle" => $"Power cycle {SelectedDroplet?.Name}? This turns it off and on again without shutting down: unsaved data can be lost.",
        _ => string.Empty,
    };

    private int _powerRun;   // the power action whose progress is shown
    private bool _replacingDroplets;   // the list is being refilled: a selection cleared meanwhile isn't the user's

    private void ClearDroplets()
    {
        Droplets.Clear();
        SelectedDroplet = null;
        DropletFields.Clear();
        DropletCountText = string.Empty;
        ShowDropletsEmpty = false;
        DropletDetailOpen = false;
        ConfirmHard = string.Empty;
        IsPowerRunning = false;
        PowerText = string.Empty;
        _powerRun++;
        IsLoadingDroplets = false;   // a stale load no longer clears it
    }

    /// <summary>Read the droplet list. False when it couldn't be read (the connection's check fails with it). A token
    /// whose scopes leave droplets out still connects: the other tabs may work with it.</summary>
    private async Task<bool> LoadDropletsAsync()
    {
        if (Api() is not { } api) return false;
        var (ct, gen) = Session();
        long keep = SelectedDroplet?.Id ?? 0;
        IsLoadingDroplets = true;
        BeginBusy();
        SetStatus("Loading droplets…");
        try
        {
            DoListResponse r;
            try { r = await Task.Run(() => api.GetAllAsync("/droplets", "droplets", ct), ct); }
            catch (OperationCanceledException) { return false; }
            if (Stale(gen)) return false;
            if (!r.Success && r.Forbidden)
            {
                // a token with custom scopes may have no droplet:read (one made for DNS only)
                Droplets.Clear();
                SelectedDroplet = null;
                DropletDetailOpen = false;
                DropletCountText = string.Empty;
                DropletsEmptyText = "This token can't read droplets" + (r.Scope.Length > 0 ? $" (it needs the {r.Scope} scope)" : string.Empty)
                                    + ". The other tabs may still work.";
                ShowDropletsEmpty = true;
                SetStatus($"{SelectedAccount?.Name}: this token can't read droplets.");
                return true;
            }
            if (!r.Success)
            {
                if (!IsConnected) ConnectProblem = r.AuthFailed ? "auth" : "other";
                Report(r, "load the droplets");
                return false;
            }
            var list = LastById(r.Items.Select(DoDroplet.From).Where(d => d != null).Select(d => d!), d => d.Id)
                       .OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase).ToList();
            // the list emptied clears the selection for a moment: a phone's open details stay open for the same droplet
            _replacingDroplets = true;
            try
            {
                Droplets.Clear();
                foreach (var d in list) Droplets.Add(d);
                SelectedDroplet = Droplets.FirstOrDefault(d => d.Id == keep) ?? Droplets.FirstOrDefault();
            }
            finally { _replacingDroplets = false; }
            if (SelectedDroplet?.Id != keep) DropletDetailOpen = false;
            DropletCountText = Droplets.Count == 1 ? "1 droplet" : $"{Droplets.Count} droplets";
            ShowDropletsEmpty = Droplets.Count == 0;
            DropletsEmptyText = "This account has no droplets yet. Create one in the DigitalOcean control panel; it shows up here.";
            SetStatus(r.Truncated ? $"Showing the first {Droplets.Count} droplets." : $"{SelectedAccount?.Name}: {DropletCountText}.");
            return true;
        }
        finally
        {
            if (!Stale(gen)) IsLoadingDroplets = false;
            EndBusy(gen);
        }
    }

    partial void OnSelectedDropletChanged(DoDroplet? value)
    {
        ConfirmHard = string.Empty;
        if (value is null && !_replacingDroplets) DropletDetailOpen = false;
        BuildDropletFields();
    }

    /// <summary>Phones: a tap on a droplet shows its details.</summary>
    public void OpenDropletDetails()
    {
        if (SelectedDroplet != null) DropletDetailOpen = true;
    }

    [RelayCommand]
    private void CloseDropletDetails() => DropletDetailOpen = false;

    private void BuildDropletFields()
    {
        DropletFields.Clear();
        if (SelectedDroplet is not { } d) return;
        foreach (var ip in d.PublicIpv4) DropletFields.Add(new HzField("IPv4", ip));
        if (d.Ipv6.Length > 0) DropletFields.Add(new HzField("IPv6", d.Ipv6));
        foreach (var ip in d.PrivateIpv4) DropletFields.Add(new HzField("Private IPv4", ip));
        string size = d.SizeSlug.Length > 0 && d.SizeText.Length > 0 ? $"{d.SizeSlug} · {d.SizeText}" : d.SizeSlug + d.SizeText;
        if (size.Length > 0) DropletFields.Add(new HzField("Size", size, mono: false, copy: false));
        string region = d.Region.Length > 0 && d.RegionSlug.Length > 0 ? $"{d.Region} ({d.RegionSlug})" : d.Region + d.RegionSlug;
        if (region.Length > 0) DropletFields.Add(new HzField("Region", region, mono: false, copy: false));
        DropletFields.Add(new HzField("Image", d.ImageText, mono: false, copy: false));
        if (d.VpcUuid.Length > 0) DropletFields.Add(new HzField("VPC", d.VpcUuid));
        if (d.Tags.Count > 0) DropletFields.Add(new HzField("Tags", string.Join(", ", d.Tags)));
        if (d.Features.Count > 0)
            DropletFields.Add(new HzField("Features", string.Join(", ", d.Features.Select(f => f.Replace('_', ' '))), mono: false, copy: false));
        if (d.Locked) DropletFields.Add(new HzField("State", "locked (it takes no actions for now)", mono: false, copy: false));
        if (d.Created.Length > 0) DropletFields.Add(new HzField("Created", d.Created, mono: false, copy: false));
    }

    [RelayCommand]
    private async Task CopyField(HzField? field)
    {
        if (field is null || !field.CanCopy) return;
        await ClipboardHelper.SetTextAsync(field.Value);
        SetStatus($"{field.Label} copied.");
    }

    // ---------- other tools ----------

    [RelayCommand]
    private void PingDroplet()
    {
        if (SelectedDroplet is { HasHost: true } d) _links?.Ping(d.HostAddress);
    }

    [RelayCommand]
    private void SshDroplet()
    {
        if (SelectedDroplet is { HasHost: true } d) _links?.Ssh(d.HostAddress);
    }

    [RelayCommand]
    private void WhoisDroplet()
    {
        if (SelectedDroplet is { HasHost: true } d) _links?.Whois(d.HostAddress);
    }

    public bool HasLinks => _links != null;

    // ---------- power ----------

    [RelayCommand]
    private Task PowerOn() => RunPowerAsync("power_on");

    [RelayCommand]
    private Task Shutdown() => RunPowerAsync("shutdown");

    [RelayCommand]
    private Task Reboot() => RunPowerAsync("reboot");

    [RelayCommand]
    private void RequestPowerOff() => ConfirmHard = SelectedDroplet is null ? string.Empty : "power_off";

    [RelayCommand]
    private void RequestPowerCycle() => ConfirmHard = SelectedDroplet is null ? string.Empty : "power_cycle";

    [RelayCommand]
    private void CancelHard() => ConfirmHard = string.Empty;

    [RelayCommand]
    private Task ConfirmHardAction()
    {
        string what = ConfirmHard;
        ConfirmHard = string.Empty;
        return what is "power_off" or "power_cycle" ? RunPowerAsync(what) : Task.CompletedTask;
    }

    private static string PowerWord(string type) => type switch
    {
        "power_on" => "Powering on",
        "shutdown" => "Shutting down",
        "reboot" => "Rebooting",
        "power_off" => "Powering off",
        "power_cycle" => "Power cycling",
        _ => "Working",
    };

    private static string PowerVerb(string type) => type switch
    {
        "power_on" => "power on",
        "shutdown" => "shut down",
        "power_off" => "power off",
        "power_cycle" => "power cycle",
        _ => type,
    };

    /// <summary>Start a power action on the selected droplet, follow it to its end, then read the droplet again.</summary>
    private async Task RunPowerAsync(string type)
    {
        if (SelectedDroplet is not { } droplet || Api() is not { } api) return;
        if (type is not ("power_on" or "shutdown" or "reboot" or "power_off" or "power_cycle")) return;
        if (IsPowerRunning)
        {
            // one action at a time (the confirmed power off / power cycle included): say so rather than do nothing
            SetError($"{PowerWord(type)} {droplet.Name} wasn't started: another power action is still running. Wait for it to finish, then try again.");
            return;
        }
        var (ct, gen) = Session();
        int run = ++_powerRun;
        IsPowerRunning = true;
        PowerText = $"{PowerWord(type)} {droplet.Name}…";
        BeginBusy();
        try
        {
            DoResponse r;
            var body = new JsonObject { ["type"] = type };
            try { r = await Task.Run(() => api.PostAsync(DigitalOceanApi.DropletPath(droplet.Id) + "/actions", body, ct), ct); }
            catch (OperationCanceledException) { return; }
            if (Stale(gen)) return;
            if (!r.Success)
            {
                Report(r, $"{PowerVerb(type)} {droplet.Name}");
                return;
            }
            WriteWorked();
            DoActionResult? done = null;
            if (DoAction.From(r.Body?["action"]) is { } action)
            {
                // no percentage to show: the seconds it has run say it is still going
                var clock = Stopwatch.StartNew();
                try
                {
                    done = await Task.Run(() => api.WaitActionAsync(droplet.Id, action, _ => OnUi(() =>
                    {
                        if (Stale(gen) || run != _powerRun) return;
                        PowerText = $"{PowerWord(type)} {droplet.Name}… {(int)clock.Elapsed.TotalSeconds} s";
                    }), ct), ct);
                }
                catch (OperationCanceledException) { return; }
                if (Stale(gen)) return;
            }
            var fresh = await RefreshDropletAsync(droplet.Id);
            if (Stale(gen)) return;
            if (done is null) SetStatus($"{PowerWord(type)} {droplet.Name}: started.");
            else if (done.Ok) SetStatus(type switch
            {
                "shutdown" when fresh is { IsOff: true } => $"{droplet.Name} is shut down.",
                "shutdown" => $"{droplet.Name} was asked to shut down. Its operating system decides when.",
                "reboot" => $"{droplet.Name} was asked to reboot. Its operating system decides when.",
                _ => $"{PowerWord(type)} {droplet.Name}: done.",
            });
            else if (done.StillRunning) SetStatus($"{PowerWord(type)} {droplet.Name}: still running at DigitalOcean. Refresh in a moment.");
            else SetError($"{PowerWord(type)} {droplet.Name} failed: {done.Error}");
        }
        finally
        {
            if (!Stale(gen) && run == _powerRun)
            {
                IsPowerRunning = false;
                PowerText = string.Empty;
            }
            EndBusy(gen);
        }
    }

    /// <summary>Read one droplet again and update its row (and the details when it is selected). Returns what was read,
    /// or null when it couldn't be.</summary>
    private async Task<DoDroplet?> RefreshDropletAsync(long id)
    {
        if (Api() is not { } api) return null;
        var (ct, gen) = Session();
        DoResponse r;
        try { r = await Task.Run(() => api.GetAsync(DigitalOceanApi.DropletPath(id), ct), ct); }
        catch (OperationCanceledException) { return null; }
        if (Stale(gen) || !r.Success || DoDroplet.From(r.Body?["droplet"]) is not { } fresh || fresh.Id != id) return null;
        int i = Droplets.ToList().FindIndex(d => d.Id == id);
        if (i < 0) return fresh;
        bool selected = SelectedDroplet?.Id == id;
        // replacing the selected row clears the list's selection for a moment: it is put back, and a phone's open
        // details stay open
        _replacingDroplets = true;
        try
        {
            Droplets[i] = fresh;
            if (selected) SelectedDroplet = fresh;
        }
        finally { _replacingDroplets = false; }
        return fresh;
    }
}
