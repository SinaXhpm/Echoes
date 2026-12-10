using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Echoes.Helpers;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace Echoes.ViewModels;

// DNS records: multi-select and the bulk actions on the checked records (delete, proxied on / off).
//
// The checks live on the records (CfRecord.IsChecked): a record stays checked while the search or the type filter hides
// it, the bar says how many of the checked ones are hidden, and a bulk action covers them too. Desktop: a check box per
// row, Shift+click checks a range, Ctrl/Cmd+click toggles a row, Space toggles the focused row, Ctrl/Cmd+A checks every
// shown row, Esc clears. Phones: the check boxes come with selection mode (a long press on a row, or the ⋯ menu's
// "Select records"); a tap then checks a row instead of opening it, and Back clears. The ⋯ menu's "Delete all records"
// checks every record of the zone and asks the bulk delete question; Cancel puts the earlier checks back.
//
// The bulk requests use Cloudflare's batch endpoint: one request takes up to BatchSize changes and is applied whole or
// not at all; the requests go one after another, so a failure in a later one keeps what the earlier ones did.
public partial class CloudflareViewModel
{
    /// <summary>Changes per batch request: the Free plan's limit (paid plans take 3,500).</summary>
    internal const int BatchSize = 200;

    /// <summary>Checked records, shown or hidden.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowBulkBar), nameof(CanBulkDelete), nameof(CheckedText), nameof(BulkDeleteText))]
    private int _checkedCount;

    /// <summary>Checked records that the search or the type filter hides.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CheckedText), nameof(BulkDeleteText))]
    private int _checkedHidden;

    /// <summary>Checked records that can be proxied (A / AAAA / CNAME).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanBulkProxy))]
    private int _checkedProxiable;

    /// <summary>The bar's check box: every shown record is checked (true), none is (false), some are (null).</summary>
    [ObservableProperty] private bool? _allShownChecked = false;

    /// <summary>Selection mode (phones): a tap checks a record instead of opening it.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowBulkBar))]
    private bool _isSelecting;

    /// <summary>The bar asks "Delete N records?".</summary>
    [ObservableProperty] private bool _bulkDeleteConfirm;

    /// <summary>A bulk request is running.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanBulkDelete), nameof(CanBulkProxy))]
    private bool _isBulkBusy;

    /// <summary>The bulk bar takes the column heads' place.</summary>
    public bool ShowBulkBar => CheckedCount > 0 || IsSelecting;
    public bool CanBulkDelete => CheckedCount > 0 && !IsBulkBusy;
    public bool CanBulkProxy => CheckedProxiable > 0 && !IsBulkBusy;

    public string CheckedText => CheckedCount == 0 ? "Tap to select"   // (selection mode on a phone: short, the bar is narrow)
        : CheckedHidden > 0 ? $"{Num(CheckedCount)} selected ({Num(CheckedHidden)} hidden)"
        : $"{Num(CheckedCount)} selected";

    public string BulkDeleteText => DeleteQuestion(CheckedCount, CheckedHidden, Records.Count, SelectedZone?.Name, _recordsTruncated);

    /// <summary>The bulk delete question: <paramref name="count"/> checked records (<paramref name="hidden"/> of them
    /// hidden) of the zone's <paramref name="total"/> loaded ones (<paramref name="truncated"/>: the zone has more).</summary>
    internal static string DeleteQuestion(int count, int hidden, int total, string? zone, bool truncated)
    {
        if (count > 1 && count == total)
        {
            string all = truncated ? $"the {Num(count)} loaded records" : $"all {Num(count)} records";
            string of = string.IsNullOrEmpty(zone) ? string.Empty : " of " + zone;
            return $"Delete {all}{of}? This can't be undone. Use Backup first to keep a copy.";
        }
        return hidden > 0
            ? $"Delete {Plural(count, "record")}, {Num(hidden)} of them hidden?"
            : $"Delete {Plural(count, "record")}?";
    }

    private CfRecord? _checkAnchor;   // where a Shift+click range starts: the record last checked or unchecked by hand

    // "Delete all records" is asking: the records checked before it checked them all (Cancel puts them back). Null
    // otherwise, and dropped once the user changes the checks by hand.
    private HashSet<CfRecord>? _checksBeforeDeleteAll;

    private static string Num(int n) => n.ToString("N0", CultureInfo.InvariantCulture);
    private static string Plural(int n, string unit) => n == 1 ? $"1 {unit}" : $"{Num(n)} {unit}s";

    // ---------- counting ----------

    internal readonly record struct CheckCounts(int Count, int Hidden, int Proxiable, bool? AllShown);

    /// <summary>The checked records of <paramref name="all"/>, and how they stand in <paramref name="shown"/> (a subset).</summary>
    internal static CheckCounts CountChecked(IEnumerable<CfRecord> all, IReadOnlyList<CfRecord> shown)
    {
        int count = 0, proxiable = 0;
        foreach (var r in all)
        {
            if (!r.IsChecked) continue;
            count++;
            if (r.CanProxy) proxiable++;
        }
        int shownChecked = 0;
        if (count > 0)
            foreach (var r in shown)
                if (r.IsChecked) shownChecked++;
        bool? allShown = shownChecked == 0 ? false : shownChecked == shown.Count ? true : null;
        return new CheckCounts(count, count - shownChecked, proxiable, allShown);
    }

    // After any change to the checks, the records or what the list shows.
    private void RecountChecked()
    {
        var c = CountChecked(Records, VisibleRecords);
        CheckedCount = c.Count;
        CheckedHidden = c.Hidden;
        CheckedProxiable = c.Proxiable;
        AllShownChecked = c.AllShown;
        OnPropertyChanged(nameof(BulkDeleteText));   // (it also says "all" when every record is checked)
        if (c.Count == 0) BulkDeleteConfirm = false;
        if (Records.Count == 0) IsSelecting = false;
    }

    // After the user unchecked something: unchecking the last one ends selection mode.
    private void AfterCheckChange()
    {
        _checksBeforeDeleteAll = null;
        RecountChecked();
        if (CheckedCount == 0) IsSelecting = false;
    }

    // ---------- checking ----------

    /// <summary>A row's check box was clicked (its binding has set the record's IsChecked already).</summary>
    [RelayCommand]
    private void RecordChecked() => AfterCheckChange();

    /// <summary>A plain click on a row's check box: the next Shift+click range starts there.</summary>
    public void SetCheckAnchor(CfRecord rec) => _checkAnchor = rec;

    /// <summary>Ctrl/Cmd+click, Space, or a tap in selection mode: check or uncheck one record.</summary>
    public void ToggleCheck(CfRecord rec)
    {
        rec.IsChecked = !rec.IsChecked;
        _checkAnchor = rec;
        AfterCheckChange();
    }

    /// <summary>Shift+click: the shown records from the last one checked by hand to <paramref name="rec"/> take
    /// <paramref name="value"/>.</summary>
    public void CheckRange(CfRecord rec, bool value)
    {
        SetRange(VisibleRecords, _checkAnchor, rec, value);
        _checkAnchor = rec;
        AfterCheckChange();
    }

    /// <summary>Every record of <paramref name="shown"/> between <paramref name="anchor"/> and <paramref name="rec"/>
    /// (both included) takes <paramref name="value"/>; just <paramref name="rec"/> when the anchor isn't shown.</summary>
    internal static void SetRange(IReadOnlyList<CfRecord> shown, CfRecord? anchor, CfRecord rec, bool value)
    {
        int to = IndexOf(shown, rec);
        if (to < 0) { rec.IsChecked = value; return; }
        int from = anchor is null ? -1 : IndexOf(shown, anchor);
        if (from < 0) from = to;
        for (int i = Math.Min(from, to); i <= Math.Max(from, to); i++) shown[i].IsChecked = value;
    }

    private static int IndexOf(IReadOnlyList<CfRecord> list, CfRecord rec)
    {
        for (int i = 0; i < list.Count; i++)
            if (ReferenceEquals(list[i], rec)) return i;
        return -1;
    }

    /// <summary>A long press on a row (phones): selection mode, with that record checked.</summary>
    public void StartSelecting(CfRecord? rec)
    {
        if (Records.Count == 0) return;
        IsSelecting = true;
        if (rec is not null)
        {
            _checksBeforeDeleteAll = null;
            rec.IsChecked = true;
            _checkAnchor = rec;
        }
        RecountChecked();
    }

    /// <summary>The ⋯ menu's "Select records" (phones): selection mode, nothing checked yet.</summary>
    [RelayCommand]
    private void SelectRecords() => StartSelecting(null);

    /// <summary>Ctrl/Cmd+A in the list: check every shown record.</summary>
    [RelayCommand]
    private void CheckAllShown() => SetShownChecks(true);

    /// <summary>The bar's check box: unchecks the shown records when all of them are checked, else checks them all.</summary>
    [RelayCommand]
    private void ToggleAllShown()
    {
        SetShownChecks(AllShownChecked != true);
        // the box has toggled itself already: when the state didn't change (nothing shown), this puts it back in line
        OnPropertyChanged(nameof(AllShownChecked));
    }

    private void SetShownChecks(bool on)
    {
        foreach (var r in VisibleRecords) r.IsChecked = on;
        _checksBeforeDeleteAll = null;
        if (on) RecountChecked();
        else AfterCheckChange();
    }

    /// <summary>The bar's ×: uncheck every record (hidden ones too) and leave selection mode.</summary>
    [RelayCommand]
    private void ClearChecks()
    {
        _checksBeforeDeleteAll = null;
        foreach (var r in Records) r.IsChecked = false;
        _checkAnchor = null;
        IsSelecting = false;
        RecountChecked();
    }

    /// <summary>Esc, and Back on a phone, on the DNS tab: closes the bulk delete question, else clears the checks. False
    /// when there was nothing to close.</summary>
    public bool EscapeChecks()
    {
        if (SelectedTabIndex != TabDns || !ShowBulkBar || IsLocked || IsPageOpen) return false;
        if (BulkDeleteConfirm) CancelBulkDelete();
        else ClearChecks();
        return true;
    }

    // A page that takes over the tool is open (the list under it isn't what Esc is for).
    private bool IsPageOpen => IsEditorOpen || IsRestoreOpen || IsImportOpen || IsDnssecOpen || IsDdnsOpen
                               || IsRuleEditorOpen || IsAddZoneOpen;

    // ---------- bulk delete ----------

    [RelayCommand]
    private void RequestBulkDelete()
    {
        if (!CanBulkDelete) return;
        _checksBeforeDeleteAll = null;
        RequestDeleteRecord(null);   // one question at a time: a row's own delete question closes
        BulkDeleteConfirm = true;
    }

    /// <summary>The ⋯ menu's "Delete all records": checks every record of the zone (hidden ones too) and asks the bulk
    /// delete question.</summary>
    [RelayCommand]
    private void DeleteAllRecords()
    {
        if (IsBulkBusy || SelectedZone is null) return;
        if (!CanBackup) { SetError("Wait until the zone's records have loaded, then delete them."); return; }
        if (Records.Count == 0) { SetStatus("This zone has no DNS records to delete."); return; }
        var before = CheckEvery(Records);
        // asked twice in a row: the first time's checks are the ones to put back
        if (_checksBeforeDeleteAll is null || !BulkDeleteConfirm) _checksBeforeDeleteAll = before;
        RecountChecked();
        RequestDeleteRecord(null);
        BulkDeleteConfirm = true;
    }

    /// <summary>Checks every record of <paramref name="records"/>; returns the ones that were checked before.</summary>
    internal static HashSet<CfRecord> CheckEvery(IEnumerable<CfRecord> records)
    {
        var before = new HashSet<CfRecord>(ReferenceEqualityComparer.Instance);
        foreach (var r in records)
        {
            if (r.IsChecked) before.Add(r);
            else r.IsChecked = true;
        }
        return before;
    }

    /// <summary>Cancel on the bulk delete question; after "Delete all records", the checks go back to what they were.</summary>
    [RelayCommand]
    private void CancelBulkDelete()
    {
        BulkDeleteConfirm = false;
        if (_checksBeforeDeleteAll is not { } before) return;
        _checksBeforeDeleteAll = null;
        foreach (var r in Records) r.IsChecked = before.Contains(r);
        RecountChecked();
    }

    [RelayCommand]
    private async Task BulkDelete()
    {
        BulkDeleteConfirm = false;
        _checksBeforeDeleteAll = null;
        if (IsBulkBusy || SelectedZone is not { } zone) return;
        var targets = Records.Where(r => r.IsChecked && !r.IsBusy).ToList();
        if (targets.Count == 0) return;
        bool all = targets.Count > 1 && targets.Count == Records.Count;
        var api = Api(out string error);
        if (api is null) { SetError(error); return; }

        var ops = targets.Select(r => new JsonObject { ["id"] = r.Id }).ToList();
        var outcome = await RunBulkAsync(api, zone, targets, "deletes", ops, $"Deleting {Plural(targets.Count, "record")}");
        if (outcome is null) return;

        // each request is all or nothing: the targets of the requests that went through are gone
        var gone = targets.Take(outcome.Done).ToList();
        int ddns = 0;
        foreach (var r in gone)
            if (DdnsService.Instance.RemoveRecord(zone.Id, r.Id)) ddns++;   // nothing left for the job to update
        if (zone.Id == SelectedZone?.Id) RemoveRecords(gone.Select(r => r.Id));

        string stopped = ddns == 0 ? string.Empty
            : $" Dynamic DNS stopped for {(ddns == 1 ? "the deleted record" : Num(ddns) + " of them")}.";
        if (outcome.Error.Length == 0)
            SetStatus((all ? $"Deleted all {Plural(gone.Count, "record")} of {zone.Name}." : $"Deleted {Plural(gone.Count, "record")}.") + stopped);
        else if (gone.Count == 0)
            SetError($"Couldn't delete the records: {outcome.Error}{ReloadHint(outcome)}");
        else
            SetError($"Deleted {Num(gone.Count)} of {Plural(targets.Count, "record")}, then: {outcome.Error}{ReloadHint(outcome)}" + stopped);
    }

    // The records with these ids leave the list (after a delete done elsewhere than the row itself).
    private void RemoveRecords(IEnumerable<string> ids)
    {
        var set = new HashSet<string>(ids, StringComparer.Ordinal);
        if (set.Count == 0) return;
        for (int i = Records.Count - 1; i >= 0; i--)
        {
            var r = Records[i];
            if (!set.Contains(r.Id)) continue;
            if (ReferenceEquals(r, _pendingDelete)) _pendingDelete = null;
            if (ReferenceEquals(r, _checkAnchor)) _checkAnchor = null;
            Records.RemoveAt(i);
        }
        RebuildTypeFilters();
        RefreshVisible();
    }

    // ---------- bulk proxied on / off ----------

    [RelayCommand]
    private Task BulkProxyOn() => BulkSetProxiedAsync(true);

    [RelayCommand]
    private Task BulkProxyOff() => BulkSetProxiedAsync(false);

    /// <summary>The checked records a bulk "proxied" (<paramref name="on"/>) or "DNS only" change applies to: the ones
    /// not in that state yet (and for proxied, the ones that can be: A / AAAA / CNAME).</summary>
    internal static List<CfRecord> ProxyTargets(IEnumerable<CfRecord> records, bool on)
        => records.Where(r => r.IsChecked && !r.IsBusy && (on ? r.CanProxy && !r.Proxied : r.Proxied)).ToList();

    private async Task BulkSetProxiedAsync(bool on)
    {
        if (IsBulkBusy || SelectedZone is not { } zone) return;
        var targets = ProxyTargets(Records, on);
        int skipped = Records.Count(r => r.IsChecked && !r.IsBusy) - targets.Count;
        if (targets.Count == 0)
        {
            SetStatus(on ? "Nothing to change: the selected records are proxied already, or can't be (only A, AAAA and CNAME records can)."
                         : "Nothing to change: none of the selected records is proxied.");
            return;
        }
        var api = Api(out string error);
        if (api is null) { SetError(error); return; }

        var ops = targets.Select(r => new JsonObject { ["id"] = r.Id, ["proxied"] = on }).ToList();
        var outcome = await RunBulkAsync(api, zone, targets, "patches", ops,
                                         on ? $"Proxying {Plural(targets.Count, "record")}" : $"Setting {Plural(targets.Count, "record")} to DNS only");
        if (outcome is null) return;

        ApplyPatched(targets.Take(outcome.Done), outcome.Records, on);
        RecountChecked();
        string state = on ? "proxied" : "DNS only";
        string skip = skipped == 0 ? string.Empty
            : on ? $" {Plural(skipped, "selected record")} skipped (proxied already, or not A, AAAA or CNAME)."
                 : $" {Plural(skipped, "selected record")} skipped (DNS only already).";
        if (outcome.Error.Length == 0)
            SetStatus($"{Plural(outcome.Done, "record")} {(outcome.Done == 1 ? "is" : "are")} {state} now." + skip);
        else if (outcome.Done == 0)
            SetError($"Couldn't change the records: {outcome.Error}{ReloadHint(outcome)}");
        else
            SetError($"{Num(outcome.Done)} of {Plural(targets.Count, "record")} are {state} now, then: {outcome.Error}{ReloadHint(outcome)}");
    }

    /// <summary>The records a batch patch went through for take what Cloudflare sent back (TTL turns Auto with the
    /// proxy, for one); a record missing from the answer just takes the new proxied state.</summary>
    internal static void ApplyPatched(IEnumerable<CfRecord> done, IReadOnlyList<CfRecord> returned, bool on)
    {
        var byId = new Dictionary<string, CfRecord>(StringComparer.Ordinal);
        foreach (var r in returned) byId[r.Id] = r;
        foreach (var r in done)
        {
            if (byId.TryGetValue(r.Id, out var saved)) r.CopyFrom(saved);
            else r.Proxied = on;
        }
    }

    // ---------- the batch requests ----------

    private static string ReloadHint(CfBatchOutcome outcome)
        => outcome.NoAnswer ? " Cloudflare may have done that part anyway: reload the records to see." : string.Empty;

    // Marks the targets busy while the requests run. Null when the session ended meanwhile (a lock, another profile).
    private async Task<CfBatchOutcome?> RunBulkAsync(CloudflareApi api, CfZone zone, List<CfRecord> targets, string kind,
                                                     List<JsonObject> ops, string doing)
    {
        int session = _sessionGen;
        foreach (var r in targets) r.IsBusy = true;
        IsBulkBusy = true;
        BeginBusy();
        SetStatus(doing + "…");
        CfBatchOutcome outcome;
        try
        {
            outcome = await RunBatchAsync(api, zone.Id, kind, ops,
                done => { if (session == _sessionGen && done < ops.Count) SetStatus($"{doing}… {Num(done)} of {Num(ops.Count)} done"); },
                _sessionCts.Token);
        }
        catch (OperationCanceledException) { return null; }
        finally
        {
            foreach (var r in targets) r.IsBusy = false;
            if (session == _sessionGen) IsBulkBusy = false;
            EndBusy(session);
        }
        return session == _sessionGen ? outcome : null;
    }

    /// <summary>What a run of batch requests did.</summary>
    internal sealed class CfBatchOutcome
    {
        /// <summary>Changes Cloudflare applied: those of the requests that went through (in the order given).</summary>
        public int Done { get; set; }
        /// <summary>The records Cloudflare sent back for them (a patched record's new state).</summary>
        public List<CfRecord> Records { get; } = new();
        /// <summary>Why the run stopped; empty when every request went through.</summary>
        public string Error { get; set; } = string.Empty;
        /// <summary>The failed request got no answer (a timeout, a lost connection): Cloudflare may have applied it.</summary>
        public bool NoAnswer { get; set; }
    }

    /// <summary>
    /// Sends <paramref name="ops"/> (each a "deletes" or "patches" item of the zone's batch endpoint, named by
    /// <paramref name="kind"/>) <see cref="BatchSize"/> at a time, one request after another, and stops at the first
    /// failure. <paramref name="progress"/> gets the number done after each request.
    /// </summary>
    internal static async Task<CfBatchOutcome> RunBatchAsync(CloudflareApi api, string zoneId, string kind,
                                                             IReadOnlyList<JsonObject> ops, Action<int>? progress,
                                                             CancellationToken ct)
    {
        string path = CloudflareApi.ZonePath(zoneId) + "/dns_records/batch";
        var outcome = new CfBatchOutcome();
        while (outcome.Done < ops.Count)
        {
            int n = Math.Min(BatchSize, ops.Count - outcome.Done);
            var items = new JsonArray();
            for (int i = 0; i < n; i++) items.Add(ops[outcome.Done + i].DeepClone());
            var r = await api.PostAsync(path, new JsonObject { [kind] = items }, CfPermission.DnsEdit, ct);
            if (!r.Success)
            {
                outcome.Error = r.Error;
                outcome.NoAnswer = r.Status == 0;
                return outcome;
            }
            // the answer is untrusted: only an object's array of well-formed records is read
            if (r.Result is JsonObject result && result[kind] is JsonArray got)
                foreach (var x in got)
                    if (CfRecord.FromApi(x) is { } rec) outcome.Records.Add(rec);
            outcome.Done += n;
            progress?.Invoke(outcome.Done);
        }
        return outcome;
    }
}
