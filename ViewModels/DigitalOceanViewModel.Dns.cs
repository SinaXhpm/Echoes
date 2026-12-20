using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Echoes.Helpers;
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Tasks;

namespace Echoes.ViewModels;

/// <summary>
/// DNS: the account's domains, a domain's records with search and a type filter, the record editor, delete (asks
/// first), a new domain, and the zone file (shown and copied: DigitalOcean has no import). DigitalOcean keeps one value
/// per record, each with its own id (two A records of one name are two records), so the editor works on one record and
/// a change sends only the fields that differ (a PATCH keeps the rest as DigitalOcean has it).
/// </summary>
public partial class DigitalOceanViewModel
{
    public const string AllTypes = "All types";
    /// <summary>The most of a zone file the screen shows; a copy takes all of it.</summary>
    public const int MaxZoneFileShown = 100_000;
    /// <summary>The lowest TTL the editor takes (DigitalOcean's own minimum isn't in its API description).</summary>
    public const int MinTtl = 30;

    private static readonly string[] CaaTags = { "issue", "issuewild", "iodef" };

    public ObservableCollection<DoDomain> Domains { get; } = new();
    /// <summary>The records the list shows: filtering replaces them in one change, not one per record (a zone with
    /// hundreds of records relaid out the list that many times on every keystroke in the search box).</summary>
    public RangeCollection<DoRecord> VisibleRecords { get; } = new();
    public ObservableCollection<string> TypeFilters { get; } = new() { AllTypes };
    public IReadOnlyList<string> RecordTypeOptions { get; } = DigitalOceanApi.RecordTypes.Where(t => t != "SOA").ToList();
    public IReadOnlyList<string> CaaTagOptions { get; } = CaaTags;

    private readonly List<DoRecord> _records = new();
    private List<string> _nameServers = new();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDomain))]
    private DoDomain? _selectedDomain;
    [ObservableProperty] private bool _domainsLoaded;
    [ObservableProperty] private bool _isLoadingDomains;
    [ObservableProperty] private bool _showDomainsEmpty;
    [ObservableProperty] private string _domainsEmptyText = string.Empty;
    [ObservableProperty] private bool _isLoadingRecords;
    [ObservableProperty] private string _searchText = string.Empty;
    [ObservableProperty] private string _selectedTypeFilter = AllTypes;
    [ObservableProperty] private string _recordCountText = string.Empty;
    [ObservableProperty] private string _recordsEmptyText = string.Empty;
    [ObservableProperty] private bool _showRecordsEmpty;
    /// <summary>The domain's own NS records: the name servers to set at the registrar.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasNameServers))]
    private string _nameServersText = string.Empty;

    // the record editor
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsOverlayOpen))]
    private bool _isRecordEditorOpen;
    [ObservableProperty] private bool _isNewRecord;
    [ObservableProperty] private string _editRecName = string.Empty;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EditRecHint), nameof(EditRecDataLabel), nameof(ShowRecDdns), nameof(EditRecHasPriority), nameof(EditRecIsSrv), nameof(EditRecIsCaa))]
    private string _editRecType = "A";
    [ObservableProperty] private string _editRecData = string.Empty;
    [ObservableProperty] private string _editRecPriority = string.Empty;
    [ObservableProperty] private string _editRecPort = string.Empty;
    [ObservableProperty] private string _editRecWeight = string.Empty;
    [ObservableProperty] private string _editRecFlags = string.Empty;
    [ObservableProperty] private string _editRecTag = "issue";
    [ObservableProperty] private string _editRecTtl = string.Empty;
    [ObservableProperty] private bool _editRecDdns;
    /// <summary>The edited record's full name and type ("www.example.com (A)"); "" for a new record.</summary>
    [ObservableProperty] private string _editRecTitle = string.Empty;
    [ObservableProperty] private string _recordEditorError = string.Empty;
    [ObservableProperty] private bool _isSavingRecord;
    private DoRecord? _editingRecord;
    private DoDomain? _editorDomain;   // the domain the editor was opened for

    // a new domain
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsOverlayOpen))]
    private bool _isAddDomainOpen;
    [ObservableProperty] private string _newDomainName = string.Empty;
    [ObservableProperty] private string _newDomainIp = string.Empty;
    [ObservableProperty] private string _addDomainError = string.Empty;
    [ObservableProperty] private bool _isAddingDomain;

    // the zone file
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsOverlayOpen))]
    private bool _isZoneFileOpen;
    [ObservableProperty] private string _zoneFileTitle = string.Empty;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanCopyZoneFile))]
    private string _zoneFileText = string.Empty;
    /// <summary>Under the zone file: its size, or "Copied".</summary>
    [ObservableProperty] private string _zoneFileNote = string.Empty;
    [ObservableProperty] private bool _isLoadingZoneFile;
    private string _zoneFileCopy = string.Empty;   // all of it (the screen may show less)
    private int _zoneFileRun;

    private int _recordLoad;
    // a sentence the next records load puts in front of its count (an editor closed by a domain change, a save)
    private string _domainNotice = string.Empty;

    public bool HasDomain => SelectedDomain != null;
    public bool HasNameServers => NameServersText.Length > 0;
    public bool CanCopyZoneFile => ZoneFileText.Length > 0;
    public bool ShowRecDdns => EditRecType is "A" or "AAAA";
    public bool EditRecHasPriority => EditRecType is "MX" or "SRV";
    public bool EditRecIsSrv => EditRecType == "SRV";
    public bool EditRecIsCaa => EditRecType == "CAA";

    public string EditRecDataLabel => EditRecType switch
    {
        "A" => "IPv4 address",
        "AAAA" => "IPv6 address",
        "CNAME" => "Points to",
        "MX" => "Mail server",
        "NS" => "Name server",
        "SRV" => "Target host",
        "TXT" => "Text",
        _ => "Value",
    };

    public string EditRecHint => EditRecType switch
    {
        "A" => "An IPv4 address.",
        "AAAA" => "An IPv6 address.",
        "CNAME" => "The host name it points to (target.example.com), or @ for the domain itself.",
        "MX" => "The mail server (mail.example.com, or @ for the domain itself) and its priority.",
        "TXT" => "The text, without quotes.",
        "NS" => "A name server (ns1.example.net).",
        "SRV" => "The target host (host.example.com) with its priority, weight and port.",
        "CAA" => "The value (letsencrypt.org) with its flags and tag.",
        _ => string.Empty,
    };

    private void ClearDns()
    {
        // the overlays first: a cleared selection must not read as "another domain was chosen"
        IsRecordEditorOpen = false;
        IsAddDomainOpen = false;
        CloseZoneFile();
        Domains.Clear();
        SelectedDomain = null;
        _records.Clear();
        VisibleRecords.Clear();
        DomainsLoaded = false;
        ShowDomainsEmpty = false;
        ShowRecordsEmpty = false;
        RecordCountText = string.Empty;
        SetNameServers();
        _domainNotice = string.Empty;
        // work of the old session no longer clears its flags (it is stale)
        IsLoadingDomains = false;
        IsLoadingRecords = false;
        IsSavingRecord = false;
        IsAddingDomain = false;
    }

    private async Task LoadDomainsAsync(string? keepDomain)
    {
        if (Api() is not { } api) return;
        var (ct, gen) = Session();
        IsLoadingDomains = true;
        BeginBusy();
        SetStatus("Loading domains…");
        try
        {
            DoListResponse r;
            try { r = await Task.Run(() => api.GetAllAsync("/domains", "domains", ct), ct); }
            catch (OperationCanceledException) { return; }
            if (Stale(gen)) return;
            if (!r.Success && r.Forbidden)
            {
                // a token with custom scopes may have no domain:read: say so on the tab, not only in the status line
                Domains.Clear();
                SelectedDomain = null;
                DomainsLoaded = true;
                DomainsEmptyText = "This token can't read domains" + (r.Scope.Length > 0 ? $" (it needs the {r.Scope} scope)" : string.Empty) + ".";
                ShowDomainsEmpty = true;
                _domainNotice = string.Empty;
                SetStatus($"{SelectedAccount?.Name}: this token can't read domains.");
                return;
            }
            if (!r.Success)
            {
                _domainNotice = string.Empty;
                Report(r, "load the domains");
                return;
            }
            var list = LastById(r.Items.Select(DoDomain.From).Where(d => d != null).Select(d => d!), d => d.Name)
                       .OrderBy(d => d.Name, StringComparer.Ordinal).ToList();
            string keep = keepDomain ?? SelectedDomain?.Name ?? string.Empty;
            if (r.Truncated) _domainNotice = $"Showing the first {list.Count} domains." + (_domainNotice.Length > 0 ? " " + _domainNotice : string.Empty);
            Domains.Clear();
            foreach (var d in list) Domains.Add(d);
            DomainsLoaded = true;
            DomainsEmptyText = "This account has no domains in DigitalOcean's DNS yet. Add one with +.";
            ShowDomainsEmpty = Domains.Count == 0;
            // a fresh object every time, so the selection changes and its records load again
            SelectedDomain = Domains.FirstOrDefault(d => d.Name == keep) ?? Domains.FirstOrDefault();
            if (Domains.Count == 0)
            {
                _domainNotice = string.Empty;
                SetStatus("No domains in this account yet. Add one with +.");
            }
        }
        finally
        {
            if (!Stale(gen)) IsLoadingDomains = false;
            EndBusy(gen);
        }
    }

    partial void OnSelectedDomainChanged(DoDomain? value)
    {
        _records.Clear();
        VisibleRecords.Clear();
        RecordCountText = string.Empty;
        ShowRecordsEmpty = false;
        SetNameServers();
        // The editor acts on the domain it was opened for: another domain closes it (a reload that brings the same
        // domain back as a new object doesn't).
        if (IsRecordEditorOpen && !IsSavingRecord && _editorDomain?.Name != value?.Name)
        {
            IsRecordEditorOpen = false;
            _domainNotice = "The record editor was closed: another domain was chosen. Nothing was saved.";
            SetStatus(_domainNotice);
        }
        if (value != null) Fire(LoadRecordsAsync, "load the records");
    }

    [RelayCommand]
    private Task ReloadRecords() => LoadRecordsAsync();

    private async Task LoadRecordsAsync()
    {
        if (SelectedDomain is not { } domain || Api() is not { } api) return;
        var (ct, gen) = Session();
        // this load's number: an earlier load (another domain) that ends later must not clear the flag of this one, nor
        // put its records over this one's
        int run = ++_recordLoad;
        IsLoadingRecords = true;
        BeginBusy();
        try
        {
            DoListResponse r;
            try { r = await Task.Run(() => api.GetAllAsync(DigitalOceanApi.RecordsPath(domain.Name), "domain_records", ct), ct); }
            catch (OperationCanceledException) { return; }
            if (Stale(gen) || run != _recordLoad || !ReferenceEquals(SelectedDomain, domain)) return;
            // the note of an editor closed by the domain change, or of a save, stays in front of the count
            string notice = _domainNotice.Length > 0 ? _domainNotice + " " : string.Empty;
            _domainNotice = string.Empty;
            if (!r.Success)
            {
                Report(r, $"load the records of {domain.Name}");
                RecordsEmptyText = "The records couldn't be loaded. Details below.";
                ShowRecordsEmpty = true;
                return;
            }
            _records.Clear();
            // by id, the last one read winning: a list that changed while it was paged can repeat a record
            _records.AddRange(LastById(r.Items.Select(n => DoRecord.From(n, domain.Name)).Where(x => x != null).Select(x => x!), x => x.Id));
            _records.Sort(CompareRecords);
            RefreshTypeFilters();
            ApplyFilter();
            ApplyDdnsMarks();
            SetNameServers();
            SetStatus($"{notice}{domain.Name}: {RecordCountText}{(r.Truncated ? " (the first ones)" : string.Empty)}.");
        }
        finally
        {
            if (!Stale(gen) && run == _recordLoad) IsLoadingRecords = false;
            EndBusy(gen);
        }
    }

    // the apex first, then by name; SOA and NS of a name before its other types; then by priority and value
    private static int CompareRecords(DoRecord a, DoRecord b)
    {
        int byApex = (a.Name == "@" ? 0 : 1).CompareTo(b.Name == "@" ? 0 : 1);
        if (byApex != 0) return byApex;
        int byName = string.CompareOrdinal(a.Name, b.Name);
        if (byName != 0) return byName;
        static int Rank(string t) => t switch { "SOA" => 0, "NS" => 1, _ => 2 };
        int byRank = Rank(a.Type).CompareTo(Rank(b.Type));
        if (byRank != 0) return byRank;
        int byType = string.CompareOrdinal(a.Type, b.Type);
        if (byType != 0) return byType;
        int byPriority = (a.Priority ?? 0).CompareTo(b.Priority ?? 0);
        if (byPriority != 0) return byPriority;
        int byData = string.CompareOrdinal(a.Data, b.Data);
        return byData != 0 ? byData : a.Id.CompareTo(b.Id);
    }

    private void RefreshTypeFilters()
    {
        string keep = SelectedTypeFilter;
        // the known types in their usual order, then any other type DigitalOcean sent
        var types = _records.Select(r => r.Type).Distinct()
                            .OrderBy(t => Array.IndexOf(DigitalOceanApi.RecordTypes, t) is int i and >= 0 ? i : int.MaxValue)
                            .ThenBy(t => t, StringComparer.Ordinal).ToList();
        TypeFilters.Clear();
        TypeFilters.Add(AllTypes);
        foreach (var t in types) TypeFilters.Add(t);
        SelectedTypeFilter = TypeFilters.Contains(keep) ? keep : AllTypes;
    }

    partial void OnSearchTextChanged(string value) => ApplyFilter();
    partial void OnSelectedTypeFilterChanged(string value) => ApplyFilter();

    private void ApplyFilter()
    {
        string q = (SearchText ?? string.Empty).Trim();
        string type = SelectedTypeFilter ?? AllTypes;
        var shown = _records.Where(r => (type == AllTypes || r.Type == type)
                                        && (q.Length == 0 || r.FullName.Contains(q, StringComparison.OrdinalIgnoreCase)
                                            || r.Data.Contains(q, StringComparison.OrdinalIgnoreCase)))
                            .ToList();
        VisibleRecords.ResetTo(shown);
        RecordCountText = shown.Count == _records.Count ? Records(_records.Count) : $"{shown.Count} of {_records.Count}";
        ShowRecordsEmpty = shown.Count == 0;
        RecordsEmptyText = _records.Count == 0 ? "This domain has no records yet." : "No record matches.";

        static string Records(int n) => n == 1 ? "1 record" : $"{n} records";
    }

    // the domain's own NS records (DigitalOcean's name servers, unless they were changed): what the registrar needs
    private void SetNameServers()
    {
        _nameServers = _records.Where(r => r.Type == "NS" && r.Name == "@")
                               .Select(r => DigitalOceanApi.Clip(r.Data.Trim().TrimEnd('.'), 253))
                               .Where(s => s.Length > 0)
                               .Distinct(StringComparer.OrdinalIgnoreCase).Take(20).ToList();
        NameServersText = string.Join(", ", _nameServers);
    }

    [RelayCommand]
    private async Task CopyNameServers()
    {
        if (_nameServers.Count == 0) return;
        await ClipboardHelper.SetTextAsync(string.Join(Environment.NewLine, _nameServers));
        SetStatus("Name servers copied.");
    }

    // ---------- the record editor ----------

    [RelayCommand]
    private void NewRecord()
    {
        if (SelectedDomain is not { } domain) return;
        _editorDomain = domain;
        _editingRecord = null;
        IsNewRecord = true;
        EditRecTitle = string.Empty;
        EditRecName = string.Empty;
        EditRecType = "A";
        EditRecData = string.Empty;
        EditRecPriority = "10";
        EditRecPort = string.Empty;
        EditRecWeight = string.Empty;
        EditRecFlags = "0";
        EditRecTag = "issue";
        EditRecTtl = "1800";   // DigitalOcean's default
        EditRecDdns = false;
        RecordEditorError = string.Empty;
        IsRecordEditorOpen = true;
    }

    [RelayCommand]
    private void EditRecord(DoRecord? rec)
    {
        if (rec is null || SelectedDomain is not { } domain) return;
        if (!rec.IsEditable)
        {
            SetStatus(rec.Type == "SOA" ? "DigitalOcean keeps the SOA record itself."
                : !DigitalOceanApi.IsRecordType(rec.Type) ? $"{rec.FullName} ({rec.Type}) is a record type this editor doesn't handle. Change it in the DigitalOcean control panel."
                : rec.Type == "CAA" && Array.IndexOf(CaaTags, rec.Tag) < 0 ? $"{rec.FullName} (CAA) has a tag this editor doesn't offer. Change it in the DigitalOcean control panel."
                : $"{rec.FullName} ({rec.Type}) holds a value this editor can't show as it is (a line break, or very long). Change it in the DigitalOcean control panel.");
            return;
        }
        _editorDomain = domain;
        _editingRecord = rec;
        IsNewRecord = false;
        EditRecTitle = $"{rec.FullName} ({rec.Type})";
        EditRecName = rec.Name;
        EditRecType = rec.Type;
        EditRecData = rec.Data;
        EditRecPriority = NumText(rec.Priority);
        EditRecPort = NumText(rec.Port);
        EditRecWeight = NumText(rec.Weight);
        EditRecFlags = NumText(rec.Flags);
        EditRecTag = rec.Tag.Length > 0 ? rec.Tag : "issue";
        EditRecTtl = NumText(rec.Ttl);
        EditRecDdns = rec.DdnsOn;
        RecordEditorError = string.Empty;
        IsRecordEditorOpen = true;

        static string NumText(int? v) => v is int i ? i.ToString(CultureInfo.InvariantCulture) : string.Empty;
    }

    [RelayCommand]
    private void CancelRecord()
    {
        if (IsSavingRecord) return;
        IsRecordEditorOpen = false;
    }

    // A new A / AAAA record with "Keep updated" ticked and no address yet: fill in the public IP.
    partial void OnEditRecDdnsChanged(bool value)
    {
        if (value && IsRecordEditorOpen && IsNewRecord && ShowRecDdns && EditRecData.Trim().Length == 0) Fire(FillRecIpAsync, "look up your public IP");
    }

    private async Task FillRecIpAsync()
    {
        var fam = EditRecType == "AAAA" ? DdnsFamily.V6 : DdnsFamily.V4;
        var known = fam == DdnsFamily.V4 ? DdnsService.Instance.LastIpv4 : DdnsService.Instance.LastIpv6;
        string? ip = known is { Address: { } a } && known.At > DateTimeOffset.UtcNow.AddMinutes(-10) ? a : null;
        if (ip is null)
        {
            DdnsIpResult r;
            try { r = await Task.Run(() => DdnsIpDetector.DetectAsync(fam, System.Threading.CancellationToken.None)); }
            catch (Exception ex) { r = new DdnsIpResult { Error = ex.Message }; }
            ip = r.Address;
            if (ip is null && IsRecordEditorOpen && IsNewRecord && EditRecDdns) RecordEditorError = r.Error;
        }
        // still the same editor and family (the type may have changed while the address was looked up)
        bool sameFamily = (EditRecType == "AAAA" ? DdnsFamily.V6 : DdnsFamily.V4) == fam && ShowRecDdns;
        if (ip != null && sameFamily && IsRecordEditorOpen && IsNewRecord && EditRecDdns && EditRecData.Trim().Length == 0) EditRecData = ip;
    }

    /// <summary>
    /// What a save sends for a record of <paramref name="type"/>, each field checked. A new record (no
    /// <paramref name="old"/>) gets its type, value, TTL and the fields its type has (priority for MX; priority, weight
    /// and port for SRV; flags and tag for CAA). An edit gets its type and only the fields that differ from
    /// <paramref name="old"/>, so DigitalOcean keeps the rest as it has it; a body with only the type means nothing
    /// changed. A value left as it was isn't checked or sent again. The name is the caller's. Null with a reason.
    /// </summary>
    internal static JsonObject? BuildRecordBody(DoRecord? old, string type, string data, string priority, string port, string weight,
                                               string flags, string tag, string ttl, out string error)
    {
        error = string.Empty;
        if (!DigitalOceanApi.IsRecordType(type) || type == "SOA") { error = "Choose a record type."; return null; }
        if (old != null && old.Type != type) { error = "A record keeps its type: add a new record for another type."; return null; }
        var body = new JsonObject { ["type"] = type };

        if (old is null || (data ?? string.Empty) != old.Data)
        {
            if (CanonData(type, data, out error) is not { } value) return null;
            if (old is null || CanonData(type, old.Data, out _) != value) body["data"] = value;
        }
        if (type is "MX" or "SRV")
        {
            if (!TryNumber(priority, 65535, out int p)) { error = "The priority is a whole number from 0 to 65535."; return null; }
            if (old is null || old.Priority != p) body["priority"] = p;
        }
        if (type == "SRV")
        {
            if (!TryNumber(weight, 65535, out int w)) { error = "The weight is a whole number from 0 to 65535."; return null; }
            if (!TryNumber(port, 65535, out int pt)) { error = "The port is a whole number from 0 to 65535."; return null; }
            if (old is null || old.Weight != w) body["weight"] = w;
            if (old is null || old.Port != pt) body["port"] = pt;
        }
        if (type == "CAA")
        {
            if (!TryNumber(flags, 255, out int f)) { error = "The flags are a whole number from 0 to 255."; return null; }
            string t = (tag ?? string.Empty).Trim().ToLowerInvariant();
            if (Array.IndexOf(CaaTags, t) < 0) { error = "Choose a tag: issue, issuewild or iodef."; return null; }
            if (old is null || old.Flags != f) body["flags"] = f;
            if (old is null || old.Tag != t) body["tag"] = t;
        }

        string tt = (ttl ?? string.Empty).Trim();
        // left empty, the TTL stays unchanged only on a record DigitalOcean sent without one
        if (tt.Length > 0 || old is not { Ttl: null })
        {
            if (!int.TryParse(tt, NumberStyles.None, CultureInfo.InvariantCulture, out int seconds) || seconds < MinTtl)
            {
                error = $"The TTL is a number of seconds, {MinTtl} or more.";
                return null;
            }
            if (old is null || old.Ttl != seconds) body["ttl"] = seconds;
        }
        return body;
    }

    /// <summary>A record's value in the form a save sends, checked for the type: an address of the type's family (in its
    /// short form), a host name (see <see cref="NormalizeHost"/>), or one line of text (one pair of quotes around all of
    /// it is taken off: the value is the text itself). Null with a reason.</summary>
    internal static string? CanonData(string type, string? input, out string error)
    {
        error = string.Empty;
        string v = (input ?? string.Empty).Trim();
        if (v.Length == 0) { error = "Enter the value."; return null; }
        if (v.Length > DoRecord.MaxDataLength) { error = $"A value is at most {DoRecord.MaxDataLength} characters."; return null; }
        if (v.Any(char.IsControl)) { error = "A value is one line, without tabs or other control characters."; return null; }
        switch (type)
        {
            case "A":
            case "AAAA":
                var fam = type == "A" ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6;
                // IPAddress.TryParse also takes "203.0.113" (203.0.0.113), "22" and octal "010": an IPv4 address must be
                // four dotted decimals, no leading zeros
                bool shape = type == "A" ? HostExtractor.IsStrictIPv4(v) : v.Contains(':') && !v.Contains('%') && !v.Contains('/');
                if (!shape || !IPAddress.TryParse(v, out var ip) || ip.AddressFamily != fam)
                {
                    error = $"\"{DigitalOceanApi.Clip(v, 45)}\" isn't an {(type == "A" ? "IPv4" : "IPv6")} address.";
                    return null;
                }
                return ip.ToString();
            case "CNAME":
            case "MX":
            case "SRV":
                return NormalizeHost(v, allowAt: true, out error);
            case "NS":
                return NormalizeHost(v, allowAt: false, out error);
            case "TXT":
            case "CAA":
                if (v.Length >= 2 && v[0] == '"' && v[^1] == '"' && !v[1..^1].Contains('"')) v = v[1..^1].Trim();
                if (v.Length == 0) { error = "Enter the value."; return null; }
                return v;
            default:
                error = "Choose a record type.";
                return null;
        }
    }

    /// <summary>A host name as a record's value (a CNAME, MX, NS or SRV target) in the form DigitalOcean's API takes:
    /// lower-case, ending with a dot; or "@" for the domain itself where <paramref name="allowAt"/>. A name of one label
    /// ("www") is refused: with the dot it would mean a top-level name, not www of this domain. Null with a reason.</summary>
    internal static string? NormalizeHost(string? input, bool allowAt, out string error)
    {
        error = string.Empty;
        string h = (input ?? string.Empty).Trim();
        if (allowAt && h == "@") return "@";
        // checked before lower-casing, which turns a few non-ASCII letters (the Kelvin sign) into ASCII ones
        if (h.Any(c => c > 0x7F))
        {
            error = "Write a host name with non-ASCII letters in its punycode form (xn--…).";
            return null;
        }
        if (h.EndsWith('.')) h = h[..^1];
        h = h.ToLowerInvariant();
        var labels = h.Split('.');
        bool ok = h.Length is > 0 and <= 253 && labels.Length >= 2
                  && labels.All(l => l.Length is > 0 and <= 63 && l.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c is '-' or '_'));
        if (!ok)
        {
            error = allowAt ? "Enter the full host name, like mail.example.com (or @ for the domain itself)."
                            : "Enter the full host name, like ns1.example.net.";
            return null;
        }
        return h + ".";
    }

    private static bool TryNumber(string? text, int max, out int value)
        => int.TryParse((text ?? string.Empty).Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out value) && value <= max;

    private static string ChangedElsewhereText(DoRecord now)
        => $"This record was changed elsewhere since you opened it, so nothing was saved. It now holds {now.DataText} (TTL {now.TtlText}). "
           + "Your changes are still here: check them, then save again.";

    // a record read again replaces its row (same id)
    private void ReplaceRecord(DoRecord fresh)
    {
        int i = _records.FindIndex(r => r.Id == fresh.Id);
        if (i < 0) return;
        _records[i] = fresh;
        ApplyFilter();
        ApplyDdnsMarks();
        SetNameServers();
    }

    /// <summary>Save the editor: a new record (POST), or the changed fields of one (PATCH).</summary>
    /// <remarks>An edit reads the record again first. When it changed elsewhere since the editor opened (the control
    /// panel, another tool, dynamic DNS), nothing is written: the editor says what the record holds now and keeps what
    /// was typed, so a save never undoes a change the user didn't see.</remarks>
    [RelayCommand]
    private async Task SaveRecordAsync()
    {
        if (IsSavingRecord || Api() is not { } api) return;
        RecordEditorError = string.Empty;
        // the domain the editor was opened for, and only while it is still the one shown
        if (_editorDomain is not { } domain || SelectedDomain?.Name != domain.Name)
        {
            RecordEditorError = "The domain changed after this editor was opened, so nothing was saved. Cancel, then open the record again from the domain you mean.";
            return;
        }
        var old = IsNewRecord ? null : _editingRecord;
        if (!IsNewRecord && old is null) { RecordEditorError = "This record is gone."; return; }
        string type = old?.Type ?? EditRecType;
        string name;
        if (old != null) name = old.Name;
        else if (DigitalOceanApi.NormalizeRecordName(EditRecName, domain.Name, out string nameError) is { } n) name = n;
        else { RecordEditorError = nameError; return; }
        if (BuildRecordBody(old, type, EditRecData, EditRecPriority, EditRecPort, EditRecWeight, EditRecFlags, EditRecTag, EditRecTtl,
                            out string bodyError) is not { } body)
        {
            RecordEditorError = bodyError;
            return;
        }
        string full = DigitalOceanApi.FullName(name, domain.Name);
        if (old is null)
        {
            string value = CfJson.Str(body["data"]);
            if (_records.Any(r => r.Name == name && r.Type == type && CanonData(type, r.Data, out _) == value))
            {
                RecordEditorError = $"{full} already has this {type} record.";
                return;
            }
            body["name"] = name;
        }
        bool wantDdns = ShowRecDdns && EditRecDdns;

        var (ct, gen) = Session();
        IsSavingRecord = true;
        BeginBusy();
        try
        {
            DoRecord? saved;
            bool changed = true;
            if (old is null)
            {
                DoResponse r;
                try { r = await Task.Run(() => api.PostAsync(DigitalOceanApi.RecordsPath(domain.Name), body, ct), ct); }
                catch (OperationCanceledException) { return; }
                if (Stale(gen)) return;
                if (!r.Success)
                {
                    if (r.ReadOnly) MarkReadOnly(true);
                    RecordEditorError = r.Error;
                    return;
                }
                WriteWorked();
                saved = DoRecord.From(r.Body?["domain_record"], domain.Name);
            }
            else
            {
                string path = DigitalOceanApi.RecordPath(domain.Name, old.Id);
                DoResponse cur;
                try { cur = await Task.Run(() => api.GetAsync(path, ct), ct); }
                catch (OperationCanceledException) { return; }
                if (Stale(gen)) return;
                if (!cur.Success)
                {
                    RecordEditorError = cur.NotFound
                        ? "This record was deleted elsewhere since you opened it, so nothing was saved. Cancel, then add it again if you still want it."
                        : "Couldn't check the record before saving, so nothing was saved: " + cur.Error;
                    return;
                }
                if (DoRecord.From(cur.Body?["domain_record"], domain.Name) is not { } now || now.Id != old.Id)
                {
                    RecordEditorError = "DigitalOcean's answer for this record couldn't be read, so nothing was saved.";
                    return;
                }
                if (!now.SameAs(old))
                {
                    // what the next save compares with: the record as it is now (the typed fields stay in the editor)
                    _editingRecord = now;
                    ReplaceRecord(now);
                    RecordEditorError = ChangedElsewhereText(now);
                    return;
                }
                changed = body.Count > 1;   // more than the type
                saved = old;
                if (changed)
                {
                    DoResponse r;
                    try { r = await Task.Run(() => api.PatchAsync(path, body, ct), ct); }
                    catch (OperationCanceledException) { return; }
                    if (Stale(gen)) return;
                    if (!r.Success)
                    {
                        if (r.ReadOnly) MarkReadOnly(true);
                        RecordEditorError = r.Error;
                        return;
                    }
                    WriteWorked();
                    if (DoRecord.From(r.Body?["domain_record"], domain.Name) is { } after && after.Id == old.Id) saved = after;
                }
            }

            IsRecordEditorOpen = false;
            string? ddnsNote = ApplyEditorDdns(domain, saved, type, wantDdns);
            _domainNotice = (changed ? $"{full} ({type}) saved." : $"{full} ({type}) didn't change.") + (ddnsNote is null ? string.Empty : " " + ddnsNote);
            SetStatus(_domainNotice);
            await LoadRecordsAsync();
        }
        finally
        {
            if (!Stale(gen)) IsSavingRecord = false;
            EndBusy(gen);
        }
    }

    // ---------- delete ----------

    [RelayCommand]
    private void RequestDeleteRecord(DoRecord? rec)
    {
        if (rec is null) return;
        if (!rec.IsEditable) { EditRecord(rec); return; }
        foreach (var r in VisibleRecords) r.PendingDelete = false;
        rec.PendingDelete = true;
    }

    [RelayCommand]
    private void CancelDeleteRecord(DoRecord? rec)
    {
        if (rec != null) rec.PendingDelete = false;
    }

    [RelayCommand]
    private async Task DeleteRecord(DoRecord? rec)
    {
        if (rec is null || !rec.IsEditable || SelectedDomain is not { } domain || Api() is not { } api) return;
        rec.PendingDelete = false;
        var (ct, gen) = Session();
        rec.IsBusy = true;
        BeginBusy();
        try
        {
            DoResponse r;
            try { r = await Task.Run(() => api.DeleteAsync(DigitalOceanApi.RecordPath(domain.Name, rec.Id), ct), ct); }
            catch (OperationCanceledException) { return; }
            if (Stale(gen)) return;
            // already gone is what was asked for
            if (!r.Success && !r.NotFound)
            {
                Report(r, $"delete {rec.FullName} ({rec.Type})");
                return;
            }
            if (r.Success) WriteWorked();
            // by id: a save that found the record changed elsewhere may have put a fresh copy in its place
            _records.RemoveAll(x => x.Id == rec.Id);
            ApplyFilter();
            SetNameServers();
            bool hadDdns = DdnsService.Instance.RemoveRecord(DdnsProvider.DigitalOcean, domain.Name, rec.IdText);
            SetStatus($"{rec.FullName} ({rec.Type}) was deleted." + (hadDdns ? " It no longer follows your public IP." : string.Empty));
        }
        finally
        {
            rec.IsBusy = false;
            EndBusy(gen);
        }
    }

    // ---------- a new domain ----------

    [RelayCommand]
    private void OpenAddDomain()
    {
        NewDomainName = string.Empty;
        NewDomainIp = string.Empty;
        AddDomainError = string.Empty;
        IsAddDomainOpen = true;
    }

    [RelayCommand]
    private void CloseAddDomain()
    {
        if (!IsAddingDomain) IsAddDomainOpen = false;
    }

    [RelayCommand]
    private async Task CreateDomainAsync()
    {
        if (IsAddingDomain || Api() is not { } api) return;
        AddDomainError = string.Empty;
        if (DigitalOceanApi.NormalizeDomain(NewDomainName, out string nameError) is not { } name) { AddDomainError = nameError; return; }
        if (Domains.Any(d => d.Name == name)) { AddDomainError = $"{name} is already in this account."; return; }
        // optional: DigitalOcean then adds an A record for the domain itself
        string ip = (NewDomainIp ?? string.Empty).Trim();
        if (ip.Length > 0 && !(HostExtractor.IsStrictIPv4(ip) && IPAddress.TryParse(ip, out var addr) && addr.AddressFamily == AddressFamily.InterNetwork))
        {
            AddDomainError = "The address is an IPv4 address like 203.0.113.10, or empty.";
            return;
        }
        var (ct, gen) = Session();
        IsAddingDomain = true;
        BeginBusy();
        try
        {
            var body = new JsonObject { ["name"] = name };
            if (ip.Length > 0) body["ip_address"] = ip;
            DoResponse r;
            try { r = await Task.Run(() => api.PostAsync("/domains", body, ct), ct); }
            catch (OperationCanceledException) { return; }
            if (Stale(gen)) return;
            if (!r.Success)
            {
                if (r.ReadOnly) MarkReadOnly(true);
                AddDomainError = r.Error;
                return;
            }
            WriteWorked();
            IsAddDomainOpen = false;
            _domainNotice = $"{name} was added. At your registrar, set its name servers to ns1.digitalocean.com, ns2.digitalocean.com and ns3.digitalocean.com.";
            SetStatus(_domainNotice);
            await LoadDomainsAsync(keepDomain: name);
        }
        finally
        {
            if (!Stale(gen)) IsAddingDomain = false;
            EndBusy(gen);
        }
    }

    // ---------- zone file ----------

    /// <summary>The selected domain's zone file, as DigitalOcean writes it from the records, read fresh.</summary>
    [RelayCommand]
    private async Task ShowZoneFileAsync()
    {
        if (SelectedDomain is not { } domain || Api() is not { } api) return;
        var (ct, gen) = Session();
        int run = ++_zoneFileRun;
        ZoneFileTitle = domain.Name;
        ZoneFileText = string.Empty;
        ZoneFileNote = string.Empty;
        _zoneFileCopy = string.Empty;
        IsLoadingZoneFile = true;
        IsZoneFileOpen = true;
        BeginBusy();
        try
        {
            DoResponse r;
            try { r = await Task.Run(() => api.GetAsync(DigitalOceanApi.DomainPath(domain.Name), ct), ct); }
            catch (OperationCanceledException) { return; }
            // closed, or opened again, meanwhile
            if (Stale(gen) || run != _zoneFileRun || !IsZoneFileOpen) return;
            if (!r.Success)
            {
                IsZoneFileOpen = false;
                Report(r, $"load the zone file of {domain.Name}");
                return;
            }
            string text = CleanZoneFile(CfJson.Str(r.Body?["domain"] is JsonObject d ? d["zone_file"] : null));
            if (text.Trim().Length == 0)
            {
                IsZoneFileOpen = false;
                SetError($"DigitalOcean sent no zone file for {domain.Name}.");
                return;
            }
            _zoneFileCopy = text;
            ZoneFileText = ShownZoneFile(text);
            int lines = text.TrimEnd('\n').Count(c => c == '\n') + 1;
            ZoneFileNote = lines == 1 ? "1 line" : $"{lines} lines";
        }
        finally
        {
            if (!Stale(gen) && run == _zoneFileRun) IsLoadingZoneFile = false;
            EndBusy(gen);
        }
    }

    [RelayCommand]
    private async Task CopyZoneFile()
    {
        if (_zoneFileCopy.Length == 0) return;
        await ClipboardHelper.SetTextAsync(_zoneFileCopy.Replace("\n", Environment.NewLine, StringComparison.Ordinal));
        ZoneFileNote = "Copied to the clipboard.";
    }

    [RelayCommand]
    private void CloseZoneFile()
    {
        _zoneFileRun++;   // a load still running lands nowhere
        IsZoneFileOpen = false;
        IsLoadingZoneFile = false;
        ZoneFileText = string.Empty;
        ZoneFileNote = string.Empty;
        _zoneFileCopy = string.Empty;
    }

    /// <summary>A zone file for the screen and the clipboard: line ends made "\n", other control characters (but tabs)
    /// shown as spaces.</summary>
    internal static string CleanZoneFile(string? text)
    {
        string s = (text ?? string.Empty).Replace("\r\n", "\n", StringComparison.Ordinal);
        var sb = new StringBuilder(s.Length);
        foreach (char c in s)
            sb.Append(c is '\n' or '\t' ? c : c == '\r' ? '\n' : char.IsControl(c) ? ' ' : c);
        return sb.ToString();
    }

    // the screen shows up to MaxZoneFileShown characters, cut at a line end
    internal static string ShownZoneFile(string text)
    {
        if (text.Length <= MaxZoneFileShown) return text;
        int cut = text.LastIndexOf('\n', MaxZoneFileShown - 1);
        if (cut <= 0)
        {
            cut = MaxZoneFileShown;
            if (char.IsHighSurrogate(text[cut - 1])) cut--;
        }
        return text[..cut] + "\n… (the rest isn't shown here: Copy takes the whole file)";
    }
}
