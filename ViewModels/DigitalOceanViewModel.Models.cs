using CommunityToolkit.Mvvm.ComponentModel;
using Echoes.Helpers;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json.Nodes;

namespace Echoes.ViewModels;

/// <summary>A saved DigitalOcean account in the picker. Its token stays in <see cref="Data"/> and is never bound to the
/// UI.</summary>
public partial class DoAccount : ObservableObject
{
    public DoAccount(DoAccountData data)
    {
        Data = data;
        _name = data.Name;
        _restored = data.Restored;
        _readOnly = data.ReadOnly;
    }

    public DoAccountData Data { get; private set; }

    [ObservableProperty] private string _name;
    /// <summary>From a backup: dynamic DNS waits until the user confirms it.</summary>
    [ObservableProperty] private bool _restored;
    /// <summary>DigitalOcean refused a change with this token (Read Only, or custom scopes without it).</summary>
    [ObservableProperty] private bool _readOnly;

    /// <summary>Take an edited copy (name, token, proxy) as the account's data.</summary>
    internal void Replace(DoAccountData data)
    {
        Data = data;
        Name = data.Name;
        Restored = data.Restored;
        ReadOnly = data.ReadOnly;
    }

    partial void OnRestoredChanged(bool value) => Data.Restored = value;
    partial void OnReadOnlyChanged(bool value) => Data.ReadOnly = value;

    public override string ToString() => Name;
}

/// <summary>One droplet: what the list shows and what its details need. Built from the API's droplet object, with every
/// string clipped (the answer is untrusted).</summary>
public partial class DoDroplet : ObservableObject
{
    public long Id { get; init; }
    public string Name { get; init; } = string.Empty;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusText), nameof(IsRunning), nameof(IsOff), nameof(IsChanging), nameof(CanPowerOn), nameof(CanPowerOff))]
    private string _status = "unknown";
    /// <summary>The size's slug ("s-1vcpu-1gb").</summary>
    public string SizeSlug { get; init; } = string.Empty;
    /// <summary>"1 vCPU · 1 GB · 25 GB".</summary>
    public string SizeText { get; init; } = string.Empty;
    public string Region { get; init; } = string.Empty;
    public string RegionSlug { get; init; } = string.Empty;
    /// <summary>The first public IPv4 (the list's); <see cref="PublicIpv4"/> has them all.</summary>
    public string Ipv4 { get; init; } = string.Empty;
    public IReadOnlyList<string> PublicIpv4 { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> PrivateIpv4 { get; init; } = Array.Empty<string>();
    public string Ipv6 { get; init; } = string.Empty;
    public string Image { get; init; } = string.Empty;
    public IReadOnlyList<string> Tags { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> Features { get; init; } = Array.Empty<string>();
    public string VpcUuid { get; init; } = string.Empty;
    public bool Locked { get; init; }
    public string Created { get; init; } = string.Empty;

    public string StatusText => Status switch
    {
        "active" => "Running",
        "off" => "Off",
        "new" => "Creating",
        "archive" => "Archived",
        _ => "Unknown",
    };

    public bool IsRunning => Status == "active";
    public bool IsOff => Status == "off";
    public bool IsChanging => !IsRunning && !IsOff;
    // an archived droplet takes no power actions
    public bool CanPowerOn => !IsRunning && Status != "archive";
    public bool CanPowerOff => !IsOff && Status != "archive";

    public string Ipv4Text => Ipv4.Length > 0 ? Ipv4 : "no IPv4";
    public string Ipv6Text => Ipv6.Length > 0 ? Ipv6 : "no IPv6";
    public string ImageText => Image.Length > 0 ? Image : "no image";

    /// <summary>The address other tools get (Ping, SSH, WHOIS): the public IPv4, else the public IPv6.</summary>
    public string HostAddress => Ipv4.Length > 0 ? Ipv4 : Ipv6;
    public bool HasHost => HostAddress.Length > 0;

    public static DoDroplet? From(JsonNode? n)
    {
        if (n is not JsonObject o || CfJson.Long(o["id"]) is not long id || !DigitalOceanApi.IsId(id)) return null;
        // a part that isn't an object (a changed or broken answer) is left out, not looked into
        var region = o["region"] as JsonObject;
        var image = o["image"] as JsonObject;
        var networks = o["networks"] as JsonObject;

        var parts = new List<string>();
        if (Num(o["vcpus"]) is { } cpus) parts.Add($"{cpus} vCPU");
        if (Num(o["memory"], 1024) is { } mem) parts.Add(mem);
        if (Num(o["disk"]) is { } disk) parts.Add($"{disk} GB");

        var pub4 = new List<string>();
        var priv4 = new List<string>();
        string ipv6 = string.Empty;
        if (networks?["v4"] is JsonArray v4)
            foreach (var a in v4.Take(20).OfType<JsonObject>())
            {
                string ip = IpOnly(CfJson.Str(a["ip_address"]), System.Net.Sockets.AddressFamily.InterNetwork);
                if (ip.Length == 0) continue;
                var list = CfJson.Str(a["type"]) == "public" ? pub4 : priv4;
                if (!list.Contains(ip)) list.Add(ip);
            }
        if (networks?["v6"] is JsonArray v6)
            foreach (var a in v6.Take(20).OfType<JsonObject>())
                if (CfJson.Str(a["type"]) == "public"
                    && IpOnly(CfJson.Str(a["ip_address"]), System.Net.Sockets.AddressFamily.InterNetworkV6) is { Length: > 0 } ip)
                {
                    ipv6 = ip;
                    break;
                }

        // "Ubuntu" + "24.04 (LTS) x64"; a name that already says the distribution is taken as it is
        string distro = Clip(CfJson.Str(image?["distribution"]), 40), imageName = Clip(CfJson.Str(image?["name"]), 80);
        string imageText = distro.Length > 0 && !imageName.StartsWith(distro, StringComparison.OrdinalIgnoreCase)
            ? (distro + " " + imageName).Trim()
            : imageName;

        string created = CfJson.Str(o["created_at"]);
        if (DateTimeOffset.TryParse(created, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var c))
            created = c.ToLocalTime().ToString("MMM d, yyyy", CultureInfo.InvariantCulture);
        else created = string.Empty;

        string vpc = CfJson.Str(o["vpc_uuid"]);
        return new DoDroplet
        {
            Id = id,
            Name = Clip(CfJson.Str(o["name"]), 80),
            Status = Clip(CfJson.Str(o["status"]), 20),
            SizeSlug = Clip(CfJson.Str(o["size_slug"]), 40),
            SizeText = string.Join(" · ", parts),
            Region = Clip(CfJson.Str(region?["name"]), 40),
            RegionSlug = Clip(CfJson.Str(region?["slug"]), 20),
            Ipv4 = pub4.FirstOrDefault() ?? string.Empty,
            PublicIpv4 = pub4,
            PrivateIpv4 = priv4,
            Ipv6 = ipv6,
            Image = imageText,
            Tags = CfJson.StrList(o["tags"]).Take(30).Select(t => Clip(t, 80)).ToList(),
            Features = CfJson.StrList(o["features"]).Take(20).Select(f => Clip(f, 40)).ToList(),
            VpcUuid = DigitalOceanApi.IsUuid(vpc) ? vpc : string.Empty,
            Locked = CfJson.Bool(o["locked"]),
            Created = created,
        };
    }

    // an address the answer gives must be one, of the family it is listed as (it goes to other tools and the clipboard)
    private static string IpOnly(string s, System.Net.Sockets.AddressFamily family)
        => System.Net.IPAddress.TryParse(s.Trim(), out var ip) && ip.AddressFamily == family ? ip.ToString() : string.Empty;

    // a plain count; with a unit step (MB) the text says "512 MB" below it and "1.5 GB" from it
    private static string? Num(JsonNode? n, int unitStep = 0)
    {
        if (n is not JsonValue v || v.GetValueKind() != System.Text.Json.JsonValueKind.Number || !v.TryGetValue(out double d)
            || !double.IsFinite(d) || d < 0 || d > 1e9) return null;
        if (unitStep == 0) return d.ToString("0.##", CultureInfo.InvariantCulture);
        return d < unitStep ? d.ToString("0", CultureInfo.InvariantCulture) + " MB" : (d / unitStep).ToString("0.##", CultureInfo.InvariantCulture) + " GB";
    }

    internal static string Clip(string? s, int max) => DigitalOceanApi.Clip(s, max);
}

/// <summary>
/// One cloud firewall rule as DigitalOcean has it: inbound (traffic from its sources) or outbound (to its destinations).
/// The rule's JSON is kept exactly as DigitalOcean sent it, since a save sends the whole firewall back (PUT replaces it):
/// what the editor doesn't change (droplets, tags, load balancers and Kubernetes clusters as sources or destinations, the
/// action, anything newer) goes back untouched. Only the texts for the screen are clipped. Two rules are the same when
/// their JSON is.
/// </summary>
public sealed class DoRule
{
    private readonly JsonObject _raw;

    private DoRule(string direction, JsonObject raw, string protocol, string ports, IReadOnlyList<string> addresses, IReadOnlyList<string> others, bool deny)
    {
        Direction = direction;
        _raw = raw;
        Protocol = protocol;
        Ports = ports;
        Addresses = addresses;
        Others = others;
        Deny = deny;
    }

    /// <summary>"in" or "out".</summary>
    public string Direction { get; }
    /// <summary>tcp, udp or icmp.</summary>
    public string Protocol { get; }
    /// <summary>As DigitalOcean writes it: "22", "8000-9000", or "0" for every port.</summary>
    public string Ports { get; }
    /// <summary>The IP addresses and CIDR blocks the rule allows, as DigitalOcean has them.</summary>
    public IReadOnlyList<string> Addresses { get; }
    /// <summary>The other sources or destinations ("droplet web-1", "tag prod" …), for the screen.</summary>
    public IReadOnlyList<string> Others { get; }
    /// <summary>The rule denies its traffic instead of allowing it.</summary>
    public bool Deny { get; }

    public bool IsIn => Direction == "in";
    public bool HasPort => Protocol is "tcp" or "udp";
    public bool AllPorts => Ports is "0" or "all" or "";
    public bool HasOthers => Others.Count > 0;

    public static readonly string[] Protocols = { "tcp", "udp", "icmp" };

    private static string TargetKey(string direction) => direction == "in" ? "sources" : "destinations";

    /// <summary>A rule of a firewall's inbound_rules ("in") or outbound_rules ("out"); null when this build can't read it
    /// (another protocol, a target that isn't an object).</summary>
    public static DoRule? From(JsonNode? n, string direction, IReadOnlyDictionary<long, string> dropletNames)
    {
        if (n is not JsonObject o || direction is not ("in" or "out")) return null;
        string proto = CfJson.Str(o["protocol"]);
        if (Array.IndexOf(Protocols, proto) < 0) return null;
        var target = o[TargetKey(direction)];
        if (target is not (null or JsonObject)) return null;
        if (o["ports"] is not (null or JsonValue) || CfJson.Str(o["action"]) is not ("" or "allow" or "deny")) return null;

        var others = new List<string>();
        if (target?["droplet_ids"] is JsonArray ids)
            foreach (var d in ids.Take(100))
                if (CfJson.Long(d) is long id)
                    others.Add(dropletNames.TryGetValue(id, out var name) ? name : "droplet " + id.ToString(CultureInfo.InvariantCulture));
        foreach (var t in CfJson.StrList(target?["tags"]).Take(50)) others.Add("tag " + DigitalOceanApi.Clip(t, 80));
        foreach (var l in CfJson.StrList(target?["load_balancer_uids"]).Take(50)) others.Add("load balancer " + DigitalOceanApi.Clip(l, 40));
        foreach (var k in CfJson.StrList(target?["kubernetes_ids"]).Take(50)) others.Add("Kubernetes cluster " + DigitalOceanApi.Clip(k, 40));
        // a kind of target this build doesn't know (DigitalOcean may add one) is named, so the rule doesn't look like it
        // allows nothing and get removed as useless; it goes back unchanged with the rule's JSON
        if (target is JsonObject all)
            foreach (var (key, value) in all.Take(20))
                if (key is not ("addresses" or "droplet_ids" or "tags" or "load_balancer_uids" or "kubernetes_ids") && !IsEmpty(value))
                    others.Add("other: " + DigitalOceanApi.Clip(key, 40));

        return new DoRule(direction, (JsonObject)o.DeepClone(), proto, CfJson.Str(o["ports"]), CfJson.StrList(target?["addresses"]), others,
                          CfJson.Str(o["action"]) == "deny");
    }

    private static bool IsEmpty(JsonNode? v)
        => v is null || v is JsonArray { Count: 0 } || v is JsonObject { Count: 0 } || (v is JsonValue && CfJson.Str(v).Length == 0);

    /// <summary>A new rule from the editor: allows the protocol on the ports from (or to) the addresses.</summary>
    public static DoRule New(string direction, string protocol, string ports, IReadOnlyList<string> addresses)
    {
        var raw = new JsonObject
        {
            ["protocol"] = protocol,
            ["ports"] = ports,
            [TargetKey(direction)] = new JsonObject { ["addresses"] = ToArray(addresses) },
        };
        return new DoRule(direction, raw, protocol, ports, addresses.ToList(), Array.Empty<string>(), deny: false);
    }

    /// <summary>This rule with what the editor changed; everything else in it stays as it was. Null
    /// <paramref name="addresses"/> keeps the rule's addresses exactly as they are.</summary>
    public DoRule With(string direction, string protocol, string ports, IReadOnlyList<string>? addresses)
    {
        var o = (JsonObject)_raw.DeepClone();
        var target = o[TargetKey(Direction)] as JsonObject ?? new JsonObject();
        o.Remove("sources");
        o.Remove("destinations");
        if (addresses != null)
        {
            if (addresses.Count > 0) target["addresses"] = ToArray(addresses);
            else target.Remove("addresses");
        }
        o[TargetKey(direction)] = target;
        o["protocol"] = protocol;
        o["ports"] = ports;
        return new DoRule(direction, o, protocol, ports, addresses?.ToList() ?? Addresses, Others, Deny);
    }

    private static JsonArray ToArray(IEnumerable<string> items)
    {
        var a = new JsonArray();
        foreach (var s in items) a.Add((JsonNode)JsonValue.Create(s)!);
        return a;
    }

    public JsonObject ToJson() => (JsonObject)_raw.DeepClone();

    public bool SameAs(DoRule other) => Direction == other.Direction && JsonNode.DeepEquals(_raw, other._raw);

    // ---- for the screen only (clipped: the answer is untrusted)
    public string PortText => HasPort ? (AllPorts ? "any" : DigitalOceanApi.Clip(Ports, 20)) : "–";
    public string TargetsText
    {
        get
        {
            var all = Addresses.Take(30).Select(i => i is "0.0.0.0/0" or "::/0" ? "any " + (i.Contains(':') ? "IPv6" : "IPv4") : DigitalOceanApi.Clip(i, 64))
                               .Concat(Others.Take(30)).ToList();
            int more = Math.Max(0, Addresses.Count - 30) + Math.Max(0, Others.Count - 30);
            return all.Count == 0 ? "nowhere" : string.Join(", ", all) + (more > 0 ? $" and {more} more" : string.Empty);
        }
    }
    public string Summary => $"{(Deny ? "Deny" : IsIn ? "In" : "Out")} {(Deny ? (IsIn ? "in " : "out ") : string.Empty)}{Protocol.ToUpperInvariant()} {PortText} {(IsIn ? "from" : "to")} {TargetsText}";
}

/// <summary>A rule row in the firewall editor: the rule, and how it differs from what DigitalOcean has.</summary>
public partial class DoRuleRow : ObservableObject
{
    public DoRuleRow(DoRule rule, string change)
    {
        Rule = rule;
        Change = change;
    }

    public DoRule Rule { get; }
    /// <summary>"" (as saved), "new" or "changed".</summary>
    public string Change { get; }
    public bool IsNew => Change == "new";
    public bool IsChanged => Change == "changed";
    public bool HasChange => Change.Length > 0;
    public string ChangeText => IsNew ? "New" : IsChanged ? "Changed" : string.Empty;
    public string DirectionText => Rule.IsIn ? "IN" : "OUT";
    public bool IsIn => Rule.IsIn;
    public string ProtocolText => Rule.Protocol.ToUpperInvariant();
    public string PortText => Rule.PortText;
    public string IpsText => Rule.TargetsText;
    public bool IsDeny => Rule.Deny;
}

/// <summary>A line of the save preview: Add / Remove and the rule.</summary>
public sealed class DoRuleChange
{
    public DoRuleChange(string action, DoRule rule)
    {
        Action = action;
        Text = rule.Summary;
    }

    public string Action { get; }
    public string Text { get; }
    public bool IsAdd => Action == "Add";
    public bool IsRemove => Action == "Remove";
}

/// <summary>A cloud firewall: its saved rules and the droplets and tags it applies to.</summary>
public partial class DoFirewall : ObservableObject
{
    public string Id { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    /// <summary>waiting, succeeded or failed: whether DigitalOcean has applied the last change.</summary>
    public string Status { get; set; } = string.Empty;
    public IReadOnlyList<DoRule> Rules { get; set; } = Array.Empty<DoRule>();
    /// <summary>"web-1", "tag prod".</summary>
    public IReadOnlyList<string> AppliedTo { get; set; } = Array.Empty<string>();
    /// <summary>A rule this build can't read (another protocol, say): a save would drop it, so the rules can't be edited
    /// here.</summary>
    public bool HasUnreadableRules { get; set; }

    public string RulesText
    {
        get
        {
            int inn = Rules.Count(r => r.IsIn), outn = Rules.Count - inn;
            return Rules.Count == 0 ? "no rules" : $"{inn} in · {outn} out";
        }
    }

    public string AppliedText => AppliedTo.Count == 0 ? "not applied" : AppliedTo.Count == 1 ? "applied to 1" : $"applied to {AppliedTo.Count}";
    public string AppliedList => AppliedTo.Count == 0 ? "Not applied to any droplet or tag." : string.Join(", ", AppliedTo);
    public string StatusText => Status switch { "waiting" => "Applying", "failed" => "Failed to apply", _ => string.Empty };
    public bool HasStatusText => StatusText.Length > 0;
    public bool StatusFailed => Status == "failed";

    internal void RaiseRules() => OnPropertyChanged(nameof(RulesText));

    /// <summary>Take what DigitalOcean has now (the same firewall read again), in place: the picker keeps its
    /// selection.</summary>
    internal void UpdateFrom(DoFirewall fresh)
    {
        Status = fresh.Status;
        Rules = fresh.Rules;
        AppliedTo = fresh.AppliedTo;
        HasUnreadableRules = fresh.HasUnreadableRules;
        OnPropertyChanged(nameof(RulesText));
        OnPropertyChanged(nameof(AppliedText));
        OnPropertyChanged(nameof(AppliedList));
        OnPropertyChanged(nameof(StatusText));
        OnPropertyChanged(nameof(HasStatusText));
        OnPropertyChanged(nameof(StatusFailed));
    }

    public static DoFirewall? From(JsonNode? n, IReadOnlyDictionary<long, string> dropletNames)
    {
        if (n is not JsonObject o || CfJson.Str(o["id"]) is not { } id || !DigitalOceanApi.IsUuid(id)) return null;
        var rules = new List<DoRule>();
        bool unreadable = false;
        foreach (var (key, direction) in new[] { ("inbound_rules", "in"), ("outbound_rules", "out") })
        {
            var list = o[key];
            if (list is null) continue;
            if (list is not JsonArray ra) { unreadable = true; continue; }
            foreach (var r in ra)
            {
                if (DoRule.From(r, direction, dropletNames) is { } rule) rules.Add(rule);
                else unreadable = true;
            }
        }
        var applied = new List<string>();
        if (o["droplet_ids"] is JsonArray ids)
            foreach (var d in ids.Take(100))
                if (CfJson.Long(d) is long did)
                    applied.Add(dropletNames.TryGetValue(did, out var name) ? name : "droplet " + did.ToString(CultureInfo.InvariantCulture));
        foreach (var t in CfJson.StrList(o["tags"]).Take(50)) applied.Add("tag " + DigitalOceanApi.Clip(t, 80));
        return new DoFirewall
        {
            Id = id.ToLowerInvariant(),
            Name = DigitalOceanApi.Clip(CfJson.Str(o["name"]), 80),
            Status = DigitalOceanApi.Clip(CfJson.Str(o["status"]), 20),
            Rules = rules,
            AppliedTo = applied,
            HasUnreadableRules = unreadable,
        };
    }
}

/// <summary>A domain in DigitalOcean's DNS.</summary>
public sealed class DoDomain
{
    /// <summary>The checked name ("example.com"): it goes into paths and dynamic DNS jobs.</summary>
    public string Name { get; init; } = string.Empty;
    /// <summary>The domain's TTL in seconds; null when DigitalOcean didn't say.</summary>
    public int? Ttl { get; init; }

    public string TtlText => Ttl is int t ? $"TTL {HzRrset.TtlLabel(t)}" : string.Empty;

    public override string ToString() => Name;

    public static DoDomain? From(JsonNode? n)
    {
        if (n is not JsonObject o) return null;
        if (DigitalOceanApi.NormalizeDomain(DigitalOceanApi.Clip(CfJson.Str(o["name"]), 260), out _) is not { } name) return null;
        int? ttl = CfJson.Int(o["ttl"]);
        return new DoDomain { Name = name, Ttl = ttl is > 0 ? ttl : null };
    }
}

/// <summary>One DNS record of a domain. DigitalOcean keeps one value per record (several A records of one name are
/// several records), each with its own id.</summary>
public partial class DoRecord : ObservableObject
{
    public long Id { get; init; }
    public string Type { get; init; } = "A";
    /// <summary>The name relative to the domain, "@" for the domain itself (kept as DigitalOcean has it).</summary>
    public string Name { get; init; } = "@";
    /// <summary>The value (an address, a host name, a text), exactly as DigitalOcean has it.</summary>
    public string Data { get; init; } = string.Empty;
    public int? Priority { get; init; }
    public int? Port { get; init; }
    public int? Weight { get; init; }
    public int? Flags { get; init; }
    public string Tag { get; init; } = string.Empty;
    public int? Ttl { get; init; }
    public string FullName { get; init; } = string.Empty;

    /// <summary>The id as a dynamic DNS job keeps it.</summary>
    public string IdText => Id.ToString(CultureInfo.InvariantCulture);
    public string DisplayName => DigitalOceanApi.Clip(Name == "@" ? "@ (" + FullName + ")" : Name, 120);

    // for the screen only (clipped); the editor and a save use the fields as they are
    public string DataText => DigitalOceanApi.Clip(Type switch
    {
        "MX" => $"{Num(Priority)} {Data}",
        "SRV" => $"{Num(Priority)} {Num(Weight)} {Num(Port)} {Data}",
        "CAA" => $"{Num(Flags)} {Tag} \"{Data}\"",
        _ => Data,
    }, 200);
    public string DataTip => DigitalOceanApi.Clip(Data, 1000);
    public string TtlText => Ttl is int t ? HzRrset.TtlLabel(t) : "–";
    public bool CanDdns => Type is "A" or "AAAA";
    /// <summary>A type this editor writes (DigitalOcean keeps the SOA record itself), with a value it can show as it is
    /// (one line, not too long) and, for CAA, a tag it offers (any other would be changed by a save).</summary>
    public bool IsEditable => DigitalOceanApi.IsRecordType(Type) && Type != "SOA" && Data.Length <= MaxDataLength && !Data.Any(char.IsControl)
                              && (Type != "CAA" || Tag is "issue" or "issuewild" or "iodef");

    /// <summary>The longest value the editor takes (and shows).</summary>
    public const int MaxDataLength = 4096;

    /// <summary>The record still holds what <paramref name="other"/> holds. A save compares the record the editor was
    /// opened on with DigitalOcean's, read right before it writes.</summary>
    public bool SameAs(DoRecord other)
        => Id == other.Id && Type == other.Type && Name == other.Name && Data == other.Data && Priority == other.Priority && Port == other.Port
           && Weight == other.Weight && Flags == other.Flags && Tag == other.Tag && Ttl == other.Ttl;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DdnsTip))]
    private bool _ddnsOn;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DdnsTip))]
    private bool _ddnsError;
    [ObservableProperty] private bool _pendingDelete;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsIdle))]
    private bool _isBusy;
    public bool IsIdle => !IsBusy;

    public string DdnsTip => !DdnsOn
        ? "Keep updated with my IP (dynamic DNS)"
        : DdnsError
            ? "Kept updated with your public IP, but the last check failed (Dynamic DNS… says why). Click to stop."
            : "Kept updated with your public IP. Click to stop.";

    private static string Num(int? v) => v is int i ? i.ToString(CultureInfo.InvariantCulture) : "?";

    public static DoRecord? From(JsonNode? n, string domain)
    {
        if (n is not JsonObject o || CfJson.Long(o["id"]) is not long id || !DigitalOceanApi.IsId(id)) return null;
        string type = DigitalOceanApi.Clip(CfJson.Str(o["type"]), 12).ToUpperInvariant();
        if (type.Length == 0 || type.Any(c => !char.IsAsciiLetterUpper(c) && !char.IsAsciiDigit(c))) return null;
        string name = DigitalOceanApi.Clip(CfJson.Str(o["name"]), 253);
        if (name.Length == 0) name = "@";
        int? ttl = CfJson.Int(o["ttl"]);
        return new DoRecord
        {
            Id = id,
            Type = type,
            Name = name,
            Data = CfJson.Str(o["data"]),
            Priority = CfJson.Int(o["priority"]),
            Port = CfJson.Int(o["port"]),
            Weight = CfJson.Int(o["weight"]),
            Flags = CfJson.Int(o["flags"]),
            Tag = DigitalOceanApi.Clip(CfJson.Str(o["tag"]), 20),
            Ttl = ttl is > 0 ? ttl : null,
            FullName = DigitalOceanApi.Clip(DigitalOceanApi.FullName(name, domain), 300),
        };
    }
}
