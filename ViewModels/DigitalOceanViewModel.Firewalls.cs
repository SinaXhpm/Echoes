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
/// Firewalls: the account's cloud firewalls with their rules and what they apply to. Rules are edited on a draft (add,
/// edit, remove); nothing reaches DigitalOcean until "Review and save" shows every change and the user saves it.
/// DigitalOcean's update REPLACES the whole firewall, so the save sends the firewall as DigitalOcean has it right then,
/// with only the rules replaced by the draft: its name, droplets and tags, and what the editor doesn't show in a rule
/// (droplets, tags, load balancers as sources; the action) go back as they were. A save that removes rules asks for a
/// tick first. "Add my IP" fills a source with this device's public address (the dynamic DNS detector's cross-checked
/// answer), as /32 or /128.
/// </summary>
public partial class DigitalOceanViewModel
{
    // what this tool lets one firewall and one rule hold (DigitalOcean's own limits aren't in its API description)
    public const int MaxRules = 50;
    public const int MaxIpsPerRule = 100;

    public ObservableCollection<DoFirewall> Firewalls { get; } = new();
    /// <summary>The selected firewall's rules as they will be saved (the draft).</summary>
    public ObservableCollection<DoRuleRow> FirewallRules { get; } = new();
    public ObservableCollection<DoRuleChange> RuleChanges { get; } = new();
    public IReadOnlyList<string> ProtocolOptions { get; } = DoRule.Protocols.Select(p => p.ToUpperInvariant()).ToList();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasFirewall), nameof(FirewallUnreadable))]
    private DoFirewall? _selectedFirewall;
    [ObservableProperty] private bool _isLoadingFirewalls;
    [ObservableProperty] private bool _firewallsLoaded;
    [ObservableProperty] private bool _showFirewallsEmpty;
    [ObservableProperty] private string _firewallsEmptyText = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanPickFirewall))]
    private bool _hasRuleChanges;
    [ObservableProperty] private string _ruleChangesText = string.Empty;

    // the rule editor
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsOverlayOpen))]
    private bool _isRuleEditorOpen;
    [ObservableProperty] private bool _isNewRule;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EditIpsLabel))]
    private int _editDirection;   // 0 in, 1 out
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EditHasPort))]
    private string _editProtocol = "TCP";
    [ObservableProperty] private string _editPort = string.Empty;
    [ObservableProperty] private string _editIps = string.Empty;
    /// <summary>What the edited rule has that the editor doesn't change (other sources, a deny action).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasEditKept))]
    private string _editKeptText = string.Empty;
    [ObservableProperty] private string _ruleEditorError = string.Empty;
    [ObservableProperty] private bool _isDetectingIp;
    private int _editIndex = -1;
    private string _editIpsAtOpen = string.Empty;

    // the save preview
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsOverlayOpen))]
    private bool _isRulePreviewOpen;
    /// <summary>Why the review is shown again (the rules changed elsewhere meanwhile); "" the first time.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasPreviewNote))]
    private string _previewNote = string.Empty;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSaveRules))]
    private int _previewRemoves;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSaveRules))]
    private bool _previewConfirmed;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSaveRules))]
    private bool _isSavingRules;

    private List<DoRule> _draft = new();

    public bool HasFirewall => SelectedFirewall != null;
    public bool ShowNoRules => HasFirewall && FirewallRules.Count == 0;
    public bool HasPreviewNote => PreviewNote.Length > 0;
    public bool HasEditKept => EditKeptText.Length > 0;
    /// <summary>The firewall has a rule this build can't read: a save would drop it, so its rules can't be edited here.</summary>
    public bool FirewallUnreadable => SelectedFirewall?.HasUnreadableRules == true;
    /// <summary>Rule changes are open (a draft, the editor, the review, a save): nothing may load DigitalOcean's rules over
    /// them.</summary>
    private bool RulesInProgress => HasRuleChanges || IsRuleEditorOpen || IsRulePreviewOpen || IsSavingRules;
    private const string UnreadableRulesText = "This firewall has a rule this version of Echoes can't show, and a save here would drop it. Edit its rules in the DigitalOcean control panel.";
    public bool CanPickFirewall => !HasRuleChanges;
    public bool EditHasPort => EditProtocol is "TCP" or "UDP";
    public string EditIpsLabel => EditDirection == 0 ? "Sources (one IP or CIDR per line)" : "Destinations (one IP or CIDR per line)";
    public bool PreviewHasRemoves => PreviewRemoves > 0;
    public string PreviewRemoveText => PreviewRemoves == 1 ? "I understand that 1 rule is removed" : $"I understand that {PreviewRemoves} rules are removed";
    public bool CanSaveRules => !IsSavingRules && (PreviewRemoves == 0 || PreviewConfirmed);

    partial void OnPreviewRemovesChanged(int value)
    {
        OnPropertyChanged(nameof(PreviewHasRemoves));
        OnPropertyChanged(nameof(PreviewRemoveText));
    }

    private void ClearFirewalls()
    {
        Firewalls.Clear();
        SelectedFirewall = null;
        FirewallRules.Clear();
        _draft = new List<DoRule>();
        FirewallsLoaded = false;
        ShowFirewallsEmpty = false;
        HasRuleChanges = false;
        IsRuleEditorOpen = false;
        IsRulePreviewOpen = false;
        // work of the old session no longer clears its flags (it is stale)
        IsLoadingFirewalls = false;
        IsSavingRules = false;
    }

    private async Task LoadFirewallsAsync()
    {
        if (Api() is not { } api) return;
        var (ct, gen) = Session();
        string keep = SelectedFirewall?.Id ?? string.Empty;
        IsLoadingFirewalls = true;
        BeginBusy();
        SetStatus("Loading firewalls…");
        try
        {
            DoListResponse r;
            try { r = await Task.Run(() => api.GetAllAsync("/firewalls", "firewalls", ct), ct); }
            catch (OperationCanceledException) { return; }
            if (Stale(gen)) return;
            if (!r.Success && r.Forbidden && !RulesInProgress)
            {
                // a token with custom scopes may have no firewall:read: say so on the tab, not only in the status line
                Firewalls.Clear();
                SelectedFirewall = null;
                FirewallsLoaded = true;
                FirewallsEmptyText = "This token can't read firewalls" + (r.Scope.Length > 0 ? $" (it needs the {r.Scope} scope)" : string.Empty) + ".";
                ShowFirewallsEmpty = true;
                SetStatus($"{SelectedAccount?.Name}: this token can't read firewalls.");
                return;
            }
            if (!r.Success)
            {
                Report(r, "load the firewalls");
                return;
            }
            // Changes were opened while this loaded: replacing the list would replace the firewall they belong to, and
            // with it the draft (a review would then "save" nothing). They stay; a save checks DigitalOcean's rules itself.
            if (RulesInProgress)
            {
                SetStatus("The firewalls weren't reloaded, so your rule changes stay. Save or discard them, then reload.");
                return;
            }
            var names = DropletNames();
            var list = LastById(r.Items.Select(n => DoFirewall.From(n, names)).Where(f => f != null).Select(f => f!), f => f.Id)
                       .OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase).ToList();
            Firewalls.Clear();
            foreach (var f in list) Firewalls.Add(f);
            FirewallsLoaded = true;
            FirewallsEmptyText = "This account has no cloud firewalls yet. Create one in the DigitalOcean control panel (Networking → Firewalls); it shows up here.";
            ShowFirewallsEmpty = Firewalls.Count == 0;
            SelectedFirewall = Firewalls.FirstOrDefault(f => f.Id == keep) ?? Firewalls.FirstOrDefault();
            SetStatus(r.Truncated ? $"Showing the first {Firewalls.Count} firewalls."
                      : Firewalls.Count == 1 ? "1 firewall." : $"{Firewalls.Count} firewalls.");
        }
        finally
        {
            if (!Stale(gen)) IsLoadingFirewalls = false;
            EndBusy(gen);
        }
    }

    partial void OnSelectedFirewallChanged(DoFirewall? value) => ResetDraft();

    private void ResetDraft()
    {
        _draft = SelectedFirewall?.Rules.ToList() ?? new List<DoRule>();
        RenderDraft();
    }

    // The rows from the draft, each marked against the saved rules: a rule found as it was is unchanged; one at the same
    // place with other values is "changed"; anything else is "new". (Removed ones show in the preview.)
    private void RenderDraft()
    {
        FirewallRules.Clear();
        var saved = SelectedFirewall?.Rules ?? Array.Empty<DoRule>();
        var unmatched = saved.ToList();
        for (int i = 0; i < _draft.Count; i++)
        {
            var rule = _draft[i];
            int same = unmatched.FindIndex(r => r.SameAs(rule));
            string change;
            if (same >= 0) { unmatched.RemoveAt(same); change = string.Empty; }
            else change = i < saved.Count && !_draft.Any(d => d.SameAs(saved[i])) ? "changed" : "new";
            FirewallRules.Add(new DoRuleRow(rule, change));
        }
        OnPropertyChanged(nameof(ShowNoRules));
        var changes = Diff(saved, _draft);
        HasRuleChanges = changes.Count > 0;
        RuleChangesText = changes.Count == 1 ? "1 change not saved" : $"{changes.Count} changes not saved";
    }

    // Added / removed rules between the saved list and the draft (a rule that moved is neither).
    internal static List<DoRuleChange> Diff(IReadOnlyList<DoRule> saved, IReadOnlyList<DoRule> draft)
    {
        var changes = new List<DoRuleChange>();
        var left = saved.ToList();
        var added = new List<DoRule>();
        foreach (var d in draft)
        {
            int at = left.FindIndex(r => r.SameAs(d));
            if (at >= 0) left.RemoveAt(at);
            else added.Add(d);
        }
        foreach (var r in left) changes.Add(new DoRuleChange("Remove", r));
        foreach (var a in added) changes.Add(new DoRuleChange("Add", a));
        return changes;
    }

    // ---------- the rule editor ----------

    [RelayCommand]
    private void NewRule()
    {
        if (SelectedFirewall is null) return;
        if (FirewallUnreadable) { SetError(UnreadableRulesText); return; }
        if (_draft.Count >= MaxRules)
        {
            SetError($"A firewall takes at most {MaxRules} rules here.");
            return;
        }
        _editIndex = -1;
        IsNewRule = true;
        EditDirection = 0;
        EditProtocol = "TCP";
        EditPort = string.Empty;
        EditIps = "0.0.0.0/0\n::/0";
        _editIpsAtOpen = EditIps;
        EditKeptText = string.Empty;
        RuleEditorError = string.Empty;
        IsRuleEditorOpen = true;
    }

    [RelayCommand]
    private void EditRule(DoRuleRow? row)
    {
        if (row is null) return;
        if (FirewallUnreadable) { SetError(UnreadableRulesText); return; }
        int i = FirewallRules.IndexOf(row);
        if (i < 0 || i >= _draft.Count) return;
        var r = _draft[i];
        _editIndex = i;
        IsNewRule = false;
        EditDirection = r.IsIn ? 0 : 1;
        EditProtocol = r.Protocol.ToUpperInvariant();
        EditPort = r.HasPort ? (r.AllPorts ? "any" : r.Ports) : string.Empty;
        EditIps = string.Join("\n", r.Addresses);
        _editIpsAtOpen = EditIps;
        EditKeptText = KeptText(r);
        RuleEditorError = string.Empty;
        IsRuleEditorOpen = true;
    }

    // what an edit leaves as it is, said in the editor
    private static string KeptText(DoRule r)
    {
        var parts = new List<string>();
        if (r.HasOthers)
        {
            string list = string.Join(", ", r.Others.Take(10)) + (r.Others.Count > 10 ? $" and {r.Others.Count - 10} more" : string.Empty);
            parts.Add($"{(r.IsIn ? "Also from" : "Also to")} {list}: these stay as they are (change them in the control panel).");
        }
        if (r.Deny) parts.Add("This rule denies its traffic, and stays a deny rule.");
        return string.Join(" ", parts);
    }

    [RelayCommand]
    private void RemoveRule(DoRuleRow? row)
    {
        if (row is null) return;
        if (FirewallUnreadable) { SetError(UnreadableRulesText); return; }
        int i = FirewallRules.IndexOf(row);
        if (i < 0 || i >= _draft.Count) return;
        _draft.RemoveAt(i);
        RenderDraft();
        SetStatus("Rule removed from the draft. Review and save to apply it, or discard.");
    }

    [RelayCommand]
    private void CancelRule()
    {
        IsRuleEditorOpen = false;
        RuleEditorError = string.Empty;
    }

    [RelayCommand]
    private void ApplyRule()
    {
        if (BuildRule(out string error) is not { } rule)
        {
            RuleEditorError = error;
            return;
        }
        if (_editIndex >= 0 && _editIndex < _draft.Count) _draft[_editIndex] = rule;
        else _draft.Add(rule);
        IsRuleEditorOpen = false;
        RenderDraft();
        SetStatus("Rule kept in the draft. Review and save to apply it.");
    }

    private DoRule? BuildRule(out string error)
    {
        error = string.Empty;
        string proto = EditProtocol.ToLowerInvariant();
        if (Array.IndexOf(DoRule.Protocols, proto) < 0) { error = "Choose a protocol."; return null; }
        var original = _editIndex >= 0 && _editIndex < _draft.Count ? _draft[_editIndex] : null;
        string ports;
        if (proto is "tcp" or "udp")
        {
            if (HetznerViewModel.NormalizePort(EditPort) is not { } p)
            {
                error = "Enter a port (22), a range (8000-8100) or any.";
                return null;
            }
            // every port is "0" to DigitalOcean; a rule that said so another way keeps its spelling
            ports = p != "any" ? p : original is { HasPort: true, AllPorts: true, Ports.Length: > 0 } ? original.Ports : "0";
        }
        else ports = original is { Protocol: "icmp", Ports.Length: > 0 } ? original.Ports : "0";   // ICMP has no ports: "0"

        // the addresses as the editor opened them are kept exactly as DigitalOcean wrote them
        List<string>? ips = null;
        if (original is null || EditIps != _editIpsAtOpen)
        {
            ips = new List<string>();
            foreach (var raw in EditIps.Split(new[] { '\n', '\r', ',', ' ', '\t', ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (HetznerViewModel.NormalizeCidr(raw, out string why) is not { } cidr)
                {
                    error = why;
                    return null;
                }
                if (!ips.Contains(cidr)) ips.Add(cidr);
            }
            if (ips.Count > MaxIpsPerRule) { error = $"A rule takes at most {MaxIpsPerRule} addresses here."; return null; }
        }
        int count = ips?.Count ?? original!.Addresses.Count;
        // a rule may also be from (or to) droplets, tags or load balancers: then it needs no address
        if (count == 0 && original?.HasOthers != true)
        {
            error = EditDirection == 0 ? "Enter at least one source (0.0.0.0/0 and ::/0 mean anywhere)." : "Enter at least one destination (0.0.0.0/0 and ::/0 mean anywhere).";
            return null;
        }
        string direction = EditDirection == 0 ? "in" : "out";
        return original is null ? DoRule.New(direction, proto, ports, ips!) : original.With(direction, proto, ports, ips);
    }

    /// <summary>"Add my IPv4" / "Add my IPv6": this device's public address, cross-checked, as a single host.</summary>
    [RelayCommand]
    private async Task AddMyIp(string? family)
    {
        if (IsDetectingIp) return;
        var fam = family == "6" ? DdnsFamily.V6 : DdnsFamily.V4;
        IsDetectingIp = true;
        RuleEditorError = string.Empty;
        try
        {
            var svc = DdnsService.Instance;
            var known = fam == DdnsFamily.V4 ? svc.LastIpv4 : svc.LastIpv6;
            string? ip = known is { Address: { } a } && known.At > DateTimeOffset.UtcNow.AddMinutes(-10) ? a : null;
            if (ip is null)
            {
                DdnsIpResult r;
                try { r = await Task.Run(() => DdnsIpDetector.DetectAsync(fam, CancellationToken.None)); }
                catch (Exception ex) { r = new DdnsIpResult { Error = ex.Message }; }
                ip = r.Address;
                if (ip is null)
                {
                    RuleEditorError = r.Error;
                    return;
                }
            }
            if (!IsRuleEditorOpen) return;
            string cidr = ip + (fam == DdnsFamily.V4 ? "/32" : "/128");
            var lines = EditIps.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.Trim()).Where(l => l.Length > 0).ToList();
            // "anywhere" plus my IP would still be anywhere: my IP replaces it
            lines.RemoveAll(l => l is "0.0.0.0/0" or "::/0");
            if (!lines.Contains(cidr)) lines.Add(cidr);
            EditIps = string.Join("\n", lines);
        }
        finally { IsDetectingIp = false; }
    }

    // ---------- review and save ----------

    [RelayCommand]
    private void DiscardRules()
    {
        ResetDraft();
        SetStatus("Changes discarded.");
    }

    [RelayCommand]
    private void ReviewRules()
    {
        if (FirewallUnreadable) { SetError(UnreadableRulesText); return; }
        OpenReview(string.Empty);
    }

    // The review of the draft against the rules it will replace; asks for the tick again whenever it is (re)built.
    private void OpenReview(string note)
    {
        if (SelectedFirewall is not { } fw) return;
        var changes = Diff(fw.Rules, _draft);
        if (changes.Count == 0) { IsRulePreviewOpen = false; return; }
        RuleChanges.Clear();
        foreach (var c in changes.OrderBy(c => c.IsAdd)) RuleChanges.Add(c);
        PreviewRemoves = changes.Count(c => c.IsRemove);
        PreviewConfirmed = false;
        PreviewNote = note;
        IsRulePreviewOpen = true;
    }

    /// <summary>The draft's rules made on <c>Loaded</c>, put on what DigitalOcean has now (<c>Draft</c>), and whether
    /// those differ (<c>Changed</c>: then nothing may be written before the user has seen the new review).</summary>
    internal sealed record RuleRebase(bool Changed, List<DoRule> Draft);

    /// <summary>
    /// A draft made on the rules as <paramref name="loaded"/>, checked against the rules DigitalOcean has now
    /// (<paramref name="current"/>). Unchanged: the draft as it is. Changed elsewhere (a colleague removed a rule in the
    /// control panel): the user's edits, taken as rules removed and rules added against what they were made on, are
    /// applied to the current rules instead, so nothing the user didn't see in a review comes back or goes away. A rule
    /// the user removed that is already gone stays gone; a rule both added appears once.
    /// </summary>
    internal static RuleRebase RebaseRules(IReadOnlyList<DoRule> loaded, IReadOnlyList<DoRule> draft, IReadOnlyList<DoRule> current)
    {
        if (SameRules(loaded, current)) return new RuleRebase(false, draft.ToList());
        var removed = loaded.ToList();
        var added = new List<DoRule>();
        foreach (var d in draft)
        {
            int at = removed.FindIndex(r => r.SameAs(d));
            if (at >= 0) removed.RemoveAt(at);   // kept as it was
            else added.Add(d);
        }
        var result = current.ToList();
        foreach (var r in removed)
        {
            int at = result.FindIndex(x => x.SameAs(r));
            if (at >= 0) result.RemoveAt(at);
        }
        foreach (var a in added)
            if (!result.Any(x => x.SameAs(a))) result.Add(a);
        return new RuleRebase(true, result);
    }

    /// <summary>The same rules, in any order (a firewall's rules have no order).</summary>
    internal static bool SameRules(IReadOnlyList<DoRule> a, IReadOnlyList<DoRule> b)
    {
        if (a.Count != b.Count) return false;
        var left = b.ToList();
        foreach (var r in a)
        {
            int at = left.FindIndex(x => x.SameAs(r));
            if (at < 0) return false;
            left.RemoveAt(at);
        }
        return true;
    }

    /// <summary>
    /// The body of the update that sets <paramref name="draft"/> as the rules of the firewall DigitalOcean just sent
    /// (<paramref name="fresh"/>). The update replaces the whole firewall, and what it leaves out goes back to its
    /// default, so everything of <paramref name="fresh"/> goes back as it is (its name, droplets, tags, and anything
    /// newer) except what only DigitalOcean writes. Null when <paramref name="fresh"/> has no name (the update needs one)
    /// or no list of droplets or tags: DigitalOcean shows those only to a token that may read them (droplet:read,
    /// tag:read), and an update without them would take the firewall off those droplets.
    /// </summary>
    internal static JsonObject? BuildFirewallBody(JsonObject fresh, IReadOnlyList<DoRule> draft)
    {
        if (CfJson.Str(fresh["name"]).Length == 0 || fresh["droplet_ids"] is not JsonArray || fresh["tags"] is not JsonArray) return null;
        var body = (JsonObject)fresh.DeepClone();
        foreach (var key in new[] { "id", "status", "created_at", "pending_changes" }) body.Remove(key);
        var inbound = new JsonArray();
        var outbound = new JsonArray();
        foreach (var rule in draft) (rule.IsIn ? inbound : outbound).Add((JsonNode)rule.ToJson());
        body["inbound_rules"] = inbound;
        body["outbound_rules"] = outbound;
        return body;
    }

    [RelayCommand]
    private void CloseRulePreview()
    {
        if (IsSavingRules) return;
        IsRulePreviewOpen = false;
        PreviewNote = string.Empty;
    }

    /// <summary>
    /// Update the firewall with the draft as its rules (it replaces the firewall as a whole), then follow DigitalOcean
    /// applying it to the droplets for a while. The firewall is read first: when its rules changed elsewhere since they
    /// were loaded, nothing is written; the draft is put on the current rules (<see cref="RebaseRules"/>) and the review
    /// is shown again, to be confirmed again. What the update sends besides the rules is that fresh read
    /// (<see cref="BuildFirewallBody"/>).
    /// </summary>
    [RelayCommand]
    private async Task SaveRulesAsync()
    {
        if (!CanSaveRules || SelectedFirewall is not { } fw || Api() is not { } api) return;
        var (ct, gen) = Session();
        IsSavingRules = true;
        BeginBusy();
        SetStatus($"Checking the rules of {fw.Name}…");
        try
        {
            DoResponse cur;
            try { cur = await Task.Run(() => api.GetAsync(DigitalOceanApi.FirewallPath(fw.Id), ct), ct); }
            catch (OperationCanceledException) { return; }
            if (Stale(gen)) return;
            if (!cur.Success)
            {
                Report(cur, $"check the rules of {fw.Name} before saving, so nothing was saved");
                return;
            }
            if (cur.Body?["firewall"] is not JsonObject freshJson || DoFirewall.From(freshJson, DropletNames()) is not { } now || now.Id != fw.Id)
            {
                SetError($"DigitalOcean's answer for {fw.Name} couldn't be read, so nothing was saved.");
                return;
            }
            var rebase = RebaseRules(fw.Rules, _draft, now.Rules);
            if (rebase.Changed || now.HasUnreadableRules)
            {
                fw.UpdateFrom(now);   // from now on the draft is compared with what DigitalOcean has
                OnPropertyChanged(nameof(FirewallUnreadable));
                _draft = rebase.Draft;
                RenderDraft();
                if (now.HasUnreadableRules)
                {
                    IsRulePreviewOpen = false;
                    SetError("Nothing was saved. " + UnreadableRulesText);
                }
                else if (!HasRuleChanges)
                {
                    IsRulePreviewOpen = false;
                    SetStatus($"The rules of {fw.Name} were changed elsewhere meanwhile, and they are already as your changes wanted. Nothing was saved.");
                }
                else
                {
                    OpenReview($"The rules of {fw.Name} were changed elsewhere (in the control panel or another tool) since they were loaded. Your changes now apply to DigitalOcean's current rules, and nothing was saved yet: check the list again, then save.");
                    SetStatus($"The rules of {fw.Name} changed elsewhere: check the review again.");
                }
                return;
            }
            if (BuildFirewallBody(freshJson, _draft) is not { } body)
            {
                SetError($"DigitalOcean's answer for {fw.Name} lacks its name, droplets or tags (the token may need droplet:read and tag:read), so nothing was saved.");
                return;
            }

            SetStatus($"Saving the rules of {fw.Name}…");
            DoResponse r;
            try { r = await Task.Run(() => api.PutAsync(DigitalOceanApi.FirewallPath(fw.Id), body, ct), ct); }
            catch (OperationCanceledException) { return; }
            if (Stale(gen)) return;
            if (!r.Success)
            {
                IsRulePreviewOpen = false;
                Report(r, $"save the rules of {fw.Name}");
                return;
            }
            WriteWorked();
            DoFirewall? saved = DoFirewall.From(r.Body?["firewall"], DropletNames()) is { } s && s.Id == fw.Id ? s : null;

            // DigitalOcean applies the rules to the droplets in the background ("waiting"): follow that for a while
            SetStatus($"Applying the rules of {fw.Name}…");
            var until = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(60);
            int misses = 0;
            while (saved is { Status: "waiting" } && DateTimeOffset.UtcNow < until && misses < 3)
            {
                DoResponse again;
                try
                {
                    await Task.Delay(DigitalOceanApi.PollInterval, ct);
                    again = await Task.Run(() => api.GetAsync(DigitalOceanApi.FirewallPath(fw.Id), ct), ct);
                }
                catch (OperationCanceledException) { return; }
                if (Stale(gen)) return;
                if (again.Success && DoFirewall.From(again.Body?["firewall"], DropletNames()) is { } f && f.Id == fw.Id) { saved = f; misses = 0; }
                else misses++;
            }

            IsRulePreviewOpen = false;
            PreviewNote = string.Empty;
            // the saved list is now DigitalOcean's answer (or the draft, when that couldn't be read)
            if (saved != null) fw.UpdateFrom(saved);
            else
            {
                fw.Rules = _draft.ToList();
                fw.RaiseRules();
            }
            OnPropertyChanged(nameof(FirewallUnreadable));
            ResetDraft();
            switch (saved?.Status)
            {
                case null: SetStatus($"The rules of {fw.Name} were saved."); break;
                case "failed": SetError($"The rules of {fw.Name} were saved, but DigitalOcean reports that applying them failed. Check the firewall in the control panel."); break;
                case "waiting": SetStatus($"The rules of {fw.Name} were saved; DigitalOcean is still applying them."); break;
                default: SetStatus($"The rules of {fw.Name} were saved and applied."); break;
            }
            IsSavingRules = false;   // done: the reload below may take DigitalOcean's spelling of the rules
            if (saved is null) await ReloadFirewallAsync(fw.Id);
        }
        finally
        {
            if (!Stale(gen)) IsSavingRules = false;
            EndBusy(gen);
        }
    }

    private async Task ReloadFirewallAsync(string id)
    {
        if (Api() is not { } api) return;
        var (ct, gen) = Session();
        DoResponse r;
        try { r = await Task.Run(() => api.GetAsync(DigitalOceanApi.FirewallPath(id), ct), ct); }
        catch (OperationCanceledException) { return; }
        if (Stale(gen) || !r.Success || DoFirewall.From(r.Body?["firewall"], DropletNames()) is not { } fresh || fresh.Id != id) return;
        // in place (the picker keeps its selection), and never over changes opened meanwhile
        if (Firewalls.FirstOrDefault(f => f.Id == id) is not { } fw || RulesInProgress) return;
        fw.UpdateFrom(fresh);
        if (ReferenceEquals(fw, SelectedFirewall))
        {
            OnPropertyChanged(nameof(FirewallUnreadable));
            ResetDraft();
        }
    }
}
