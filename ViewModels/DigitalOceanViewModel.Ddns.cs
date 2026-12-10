using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Echoes.Helpers;
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading;

namespace Echoes.ViewModels;

/// <summary>
/// Dynamic DNS in the DigitalOcean tool: the ↻ action on A / AAAA records, the editor's "Keep updated with my IP", and
/// the panel listing this tool's jobs. The work is done by <see cref="DdnsService"/> (the same background updater the
/// Cloudflare and Hetzner tools use), which keeps its own sealed copy of the account's token so it runs with nothing
/// open. A job follows one record (DigitalOcean keeps one value per record), named by its domain and id.
/// </summary>
public partial class DigitalOceanViewModel
{
    /// <summary>This tool's jobs (every account), for the panel. The rows are the Cloudflare tool's own kind.</summary>
    public ObservableCollection<CfDdnsRow> DdnsRows { get; } = new();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsOverlayOpen))]
    private bool _isDdnsOpen;
    [ObservableProperty] private bool _hasDdns;
    [ObservableProperty] private string _ddnsChipText = "DDNS";
    [ObservableProperty] private bool _ddnsAllOk;
    [ObservableProperty] private bool _ddnsHasProblem;
    [ObservableProperty] private string _ddnsPublicText = string.Empty;
    [ObservableProperty] private bool _ddnsUnreadable;

    private Dictionary<string, DdnsJobInfo> _ddnsByRecord = new(StringComparer.Ordinal);
    private int _ddnsRefreshPosted;
    private DispatcherTimer? _ddnsTimer;

    private void InitDdns()
    {
        DdnsService.Start();   // idempotent: the app starts it at launch
        DdnsService.Instance.Changed += () =>
        {
            if (Interlocked.Exchange(ref _ddnsRefreshPosted, 1) == 0)
                Dispatcher.UIThread.Post(() =>
                {
                    Volatile.Write(ref _ddnsRefreshPosted, 0);
                    RefreshDdns();
                }, DispatcherPriority.Background);
        };
        Dispatcher.UIThread.Post(RefreshDdns, DispatcherPriority.Background);
    }

    private static string RecordKey(string domain, string recordId) => domain + "|" + recordId;

    private void RefreshDdns()
    {
        var svc = DdnsService.Instance;
        var jobs = svc.Jobs.Where(j => j.Provider == DdnsProvider.DigitalOcean).ToList();
        _ddnsByRecord = new Dictionary<string, DdnsJobInfo>(StringComparer.Ordinal);
        foreach (var j in jobs) _ddnsByRecord[RecordKey(j.ZoneId, j.RecordId)] = j;

        if (DdnsRows.Count == jobs.Count && DdnsRows.Select(r => r.Id).SequenceEqual(jobs.Select(j => j.Id)))
            for (int i = 0; i < jobs.Count; i++) DdnsRows[i].Update(jobs[i]);
        else
        {
            DdnsRows.Clear();
            foreach (var j in jobs) DdnsRows.Add(new CfDdnsRow(j));
        }
        ApplyDdnsMarks();

        HasDdns = jobs.Count > 0;
        DdnsChipText = jobs.Count > 0 ? $"DDNS {jobs.Count}" : "DDNS";
        DdnsHasProblem = jobs.Any(j => !j.Busy && j.State is DdnsState.Error or DdnsState.NoIp);
        DdnsAllOk = jobs.Count > 0 && !DdnsHasProblem && jobs.All(j => j.State is DdnsState.UpToDate or DdnsState.Updated);
        DdnsUnreadable = svc.IsUnreadable;
        RefreshDdnsPublicText();
    }

    private void RefreshDdnsPublicText()
    {
        var svc = DdnsService.Instance;
        var parts = new List<string>();
        DateTimeOffset? at = null;
        foreach (var ip in new[] { svc.LastIpv4, svc.LastIpv6 })
        {
            if (ip is null) continue;
            string fam = ip.Family == DdnsFamily.V4 ? "IPv4" : "IPv6";
            parts.Add(ip.Address is { } a ? $"{fam} {a}" : $"{fam} unknown");
            if (at is null || ip.At > at) at = ip.At;
        }
        DdnsPublicText = parts.Count == 0
            ? "Your public IP is looked up when a record is due."
            : "Public " + string.Join(" · ", parts) + " · checked " + CloudflareViewModel.Ago(at!.Value);
    }

    private void ApplyDdnsMarks()
    {
        string domain = SelectedDomain?.Name ?? string.Empty;
        foreach (var r in _records)
        {
            if (!r.CanDdns) continue;
            bool on = _ddnsByRecord.TryGetValue(RecordKey(domain, r.IdText), out var job);
            r.DdnsOn = on;
            r.DdnsError = on && job!.State is DdnsState.Error or DdnsState.NoIp;
        }
    }

    // While Echoes is on screen (iOS), while Android keeps it running, or while it runs (the desktop's tray).
    private static string DdnsWhile => OperatingSystem.IsIOS() ? "while Echoes is on screen"
        : OperatingSystem.IsAndroid() ? "while Android keeps Echoes running"
        : "while Echoes runs";

    /// <summary>The ↻ button on an A / AAAA record: start or stop keeping it on the public IP.</summary>
    [RelayCommand]
    private void ToggleDdns(DoRecord? rec)
    {
        if (rec is null || !rec.CanDdns || SelectedDomain is not { } domain) return;
        var svc = DdnsService.Instance;
        if (svc.Has(DdnsProvider.DigitalOcean, domain.Name, rec.IdText))
        {
            svc.RemoveRecord(DdnsProvider.DigitalOcean, domain.Name, rec.IdText);
            rec.DdnsOn = false;
            rec.DdnsError = false;
            SetStatus($"{rec.FullName} ({rec.Type}) no longer follows your public IP; its saved token copy was deleted.");
            return;
        }
        if (AddDdns(domain, rec) is { } error)
        {
            SetError(error);
            return;
        }
        rec.DdnsOn = true;
        SetStatus($"{rec.FullName} ({rec.Type}) now follows your public {(rec.Type == "AAAA" ? "IPv6" : "IPv4")}: checked now, then every 5 minutes {DdnsWhile}.");
    }

    private string? AddDdns(DoDomain domain, DoRecord rec)
    {
        if (SelectedAccount is not { } a) return "Pick an account first.";
        if (a.Restored) return "This account came from a backup. Confirm it is yours (the note above) before dynamic DNS uses its token.";
        var cred = DdnsCred(a.Data);
        if (!cred.IsUsable) return "This account has no API token.";
        return DdnsService.Instance.Add(cred, a.Name, domain.Name, domain.Name, rec.IdText, rec.FullName, rec.Type, rec.Data);
    }

    /// <summary>The editor's checkbox, after a save. <paramref name="rec"/> is the record as saved (null when
    /// DigitalOcean's answer didn't include a new one). A sentence for the status line, or null when nothing changed.</summary>
    private string? ApplyEditorDdns(DoDomain domain, DoRecord? rec, string type, bool want)
    {
        if (type is not ("A" or "AAAA")) return null;
        if (rec is null)
            return want ? "Dynamic DNS wasn't turned on: DigitalOcean's answer didn't include the new record. Turn it on with ↻ once it shows in the list." : null;
        var svc = DdnsService.Instance;
        bool has = svc.Has(DdnsProvider.DigitalOcean, domain.Name, rec.IdText);
        if (want == has) return null;
        if (!want)
        {
            svc.RemoveRecord(DdnsProvider.DigitalOcean, domain.Name, rec.IdText);
            return "It no longer follows your public IP.";
        }
        string? error = AddDdns(domain, rec);
        return error != null ? "Dynamic DNS wasn't turned on: " + error : "It now follows your public IP.";
    }

    [RelayCommand]
    private void OpenDdns()
    {
        RefreshDdns();
        IsDdnsOpen = true;
    }

    [RelayCommand]
    private void CloseDdns() => IsDdnsOpen = false;

    [RelayCommand]
    private void DdnsCheckNow()
    {
        DdnsService.Instance.CheckNow();
        SetStatus(DdnsRows.Count == 0 ? "No record follows your public IP yet." : "Checking your public IP and the records now…");
    }

    /// <summary>The panel's remove: the record stays as it is in DNS; only the updating (and its token copy) stops.</summary>
    [RelayCommand]
    private void RemoveDdns(CfDdnsRow? row)
    {
        if (row is null || !DdnsService.Instance.Remove(row.Id)) return;
        if (_records.FirstOrDefault(r => r.IdText == row.Info.RecordId && SelectedDomain?.Name == row.Info.ZoneId) is { } rec)
        {
            rec.DdnsOn = false;
            rec.DdnsError = false;
        }
        SetStatus($"{row.Title} ({row.Type}) no longer follows your public IP; its saved token copy was deleted.");
    }

    partial void OnIsDdnsOpenChanged(bool value)
    {
        _ddnsTimer?.Stop();
        _ddnsTimer = null;
        if (!value) return;
        _ddnsTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
        _ddnsTimer.Tick += (_, _) =>
        {
            foreach (var r in DdnsRows) r.Apply();
            RefreshDdnsPublicText();
        };
        _ddnsTimer.Start();
    }
}
