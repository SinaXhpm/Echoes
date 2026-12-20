using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Echoes.Helpers;
using System;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;

namespace Echoes.ViewModels;

/// <summary>
/// Floating IPs: addresses that belong to the project instead of to a server, so one can be moved from a server to
/// another in seconds (a failover address). An IPv4 is a single address, an IPv6 a whole /64.
///
/// The tab lists them with the server each is routed to and shows the selected one's details. Making one, routing it,
/// parking it, naming it, its reverse DNS, its delete protection and deleting it all go through the shared action form
/// in .ServerActions.
/// </summary>
public partial class HetznerViewModel
{
    public ObservableCollection<HzFloatingIp> FloatingIps { get; } = new();
    public ObservableCollection<HzField> FloatingIpFields { get; } = new();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasFloatingIp))]
    private HzFloatingIp? _selectedFloatingIp;

    [ObservableProperty] private bool _isLoadingFloatingIps;
    [ObservableProperty] private string _floatingIpCountText = string.Empty;
    [ObservableProperty] private bool _showFloatingIpsEmpty;

    /// <summary>Phones: the selected address's details are shown in place of the list.</summary>
    [ObservableProperty] private bool _floatingIpDetailOpen;

    public bool HasFloatingIp => SelectedFloatingIp != null;

    /// <summary>The list has been read once for this project.</summary>
    public bool FloatingIpsLoaded { get; private set; }

    // the list is being refilled: a selection cleared meanwhile isn't the user's
    private bool _replacingFloatingIps;

    private void ClearFloatingIps()
    {
        FloatingIps.Clear();
        SelectedFloatingIp = null;
        FloatingIpFields.Clear();
        FloatingIpCountText = string.Empty;
        ShowFloatingIpsEmpty = false;
        FloatingIpDetailOpen = false;
        FloatingIpsLoaded = false;
    }

    /// <summary>Read the project's floating IPs. <paramref name="quiet"/> keeps a refresh after another action from
    /// writing over that action's own status line.</summary>
    private async Task LoadFloatingIpsAsync(bool quiet = false)
    {
        if (Api() is not { } api) return;
        var (ct, gen) = Session();
        long keep = SelectedFloatingIp?.Id ?? 0;
        IsLoadingFloatingIps = true;
        BeginBusy();
        if (!quiet) SetStatus("Loading floating IPs…");
        try
        {
            HzListResponse r;
            try { r = await Task.Run(() => api.GetAllAsync("/floating_ips", "floating_ips", ct), ct); }
            catch (OperationCanceledException) { return; }
            if (Stale(gen)) return;
            if (!r.Success)
            {
                Report(r, "load the floating IPs");
                return;
            }
            var list = LastById(r.Items.Select(HzFloatingIp.From).Where(f => f != null).Select(f => f!), f => f.Id)
                       .OrderBy(f => f.DisplayName, StringComparer.OrdinalIgnoreCase).ToList();
            _replacingFloatingIps = true;
            try
            {
                FloatingIps.Clear();
                foreach (var f in list) FloatingIps.Add(f);
                SelectedFloatingIp = FloatingIps.FirstOrDefault(f => f.Id == keep) ?? FloatingIps.FirstOrDefault();
            }
            finally { _replacingFloatingIps = false; }
            if (SelectedFloatingIp?.Id != keep) FloatingIpDetailOpen = false;
            FloatingIpsLoaded = true;
            FloatingIpCountText = FloatingIps.Count == 1 ? "1 floating IP" : $"{FloatingIps.Count} floating IPs";
            ShowFloatingIpsEmpty = FloatingIps.Count == 0;
            LinkFloatingIps();
            BuildServerFields();   // the server's details list the addresses routed to it
            if (!quiet)
                SetStatus(r.Truncated ? $"Showing the first {FloatingIps.Count} floating IPs."
                                      : $"{SelectedProject?.Name}: {FloatingIpCountText}.");
        }
        finally
        {
            if (!Stale(gen)) IsLoadingFloatingIps = false;
            EndBusy(gen);
        }
    }

    /// <summary>Put the server names on the addresses routed to them (either list can load first).</summary>
    private void LinkFloatingIps()
    {
        if (FloatingIps.Count == 0) return;
        var names = ServerNames();
        foreach (var f in FloatingIps)
            f.ServerName = f.ServerId is long id && names.TryGetValue(id, out var name) ? name : string.Empty;
    }

    partial void OnSelectedFloatingIpChanged(HzFloatingIp? value)
    {
        if (value is null && !_replacingFloatingIps) FloatingIpDetailOpen = false;
        BuildFloatingIpFields();
    }

    /// <summary>Phones: a tap on an address shows its details.</summary>
    public void OpenFloatingIpDetails()
    {
        if (SelectedFloatingIp != null) FloatingIpDetailOpen = true;
    }

    [RelayCommand]
    private void CloseFloatingIpDetails() => FloatingIpDetailOpen = false;

    private void BuildFloatingIpFields()
    {
        FloatingIpFields.Clear();
        if (SelectedFloatingIp is not { } f) return;
        FloatingIpFields.Add(new HzField(f.TypeText, f.Ip));
        FloatingIpFields.Add(new HzField("Routed to", f.AssignedText, mono: false, copy: false));
        if (f.HomeLocation.Length > 0)
            FloatingIpFields.Add(new HzField("Home location",
                f.HomeLocationCode.Length > 0 ? $"{f.HomeLocation} ({f.HomeLocationCode})" : f.HomeLocation, mono: false, copy: false));
        foreach (var ptr in f.Ptrs) FloatingIpFields.Add(new HzField("Reverse DNS", ptr.Text));
        FloatingIpFields.Add(new HzField("Protection", f.ProtectDelete ? "delete" : "none", mono: false, copy: false));
        if (f.Blocked) FloatingIpFields.Add(new HzField("State", "blocked by Hetzner", mono: false, copy: false));
        if (f.Description.Length > 0) FloatingIpFields.Add(new HzField("Description", f.Description, mono: false));
        if (f.Labels.Count > 0) FloatingIpFields.Add(new HzField("Labels", string.Join(", ", f.Labels)));
        if (f.Created.Length > 0) FloatingIpFields.Add(new HzField("Created", f.Created, mono: false, copy: false));
    }

    [RelayCommand]
    private void PingFloatingIp()
    {
        if (SelectedFloatingIp is { } f && f.FirstAddress.Length > 0) _links?.Ping(f.FirstAddress);
    }

    [RelayCommand]
    private void WhoisFloatingIp()
    {
        if (SelectedFloatingIp is { } f && f.FirstAddress.Length > 0) _links?.Whois(f.FirstAddress);
    }

    /// <summary>Read one floating IP again and update its row (and the details when it is selected).</summary>
    private async Task RefreshFloatingIpAsync(long id)
    {
        if (Api() is not { } api) return;
        var (ct, gen) = Session();
        HzResponse r;
        try { r = await Task.Run(() => api.GetAsync(HetznerApi.FloatingIpPath(id), ct), ct); }
        catch (OperationCanceledException) { return; }
        if (Stale(gen) || !r.Success || HzFloatingIp.From(r.Body?["floating_ip"]) is not { } fresh) return;
        int i = FloatingIps.ToList().FindIndex(f => f.Id == id);
        if (i < 0) return;
        bool selected = SelectedFloatingIp?.Id == id;
        _replacingFloatingIps = true;
        try
        {
            FloatingIps[i] = fresh;
            if (selected) SelectedFloatingIp = fresh;
        }
        finally { _replacingFloatingIps = false; }
        LinkFloatingIps();
        BuildFloatingIpFields();
        BuildServerFields();
    }

    // ---------- the action form ----------

    private void SetupFloatingIpAct(HzActKind kind)
    {
        if (kind == HzActKind.FipCreate)
        {
            ActTitle = "New floating IP";
            ActText = "An address of the project that any of its servers can answer on. Hetzner bills it whether or not it is routed to a server.";
            ActNote = "The server has to be told about the address as well: add it to the server's own network settings.";
            ActHasPick = true;
            ActPickLabel = "Kind";
            ActPickOptions.Add(new HzOption("ipv4", "IPv4", "one address"));
            ActPickOptions.Add(new HzOption("ipv6", "IPv6", "a whole /64"));
            ActPick = ActPickOptions[0];
            ActHasPick2 = true;
            ActPick2Label = "Home location";
            ActHasText = true;
            ActTextLabel = "Name";
            ActTextHint = "Optional — Hetzner picks one otherwise";
            ActTextMax = 80;
            ActHasText2 = true;
            ActText2Label = "Description";
            ActText2Hint = "Optional";
            ActButton = "Create";
            FillLocations();
            return;
        }

        if (SelectedFloatingIp is not { } f) return;
        switch (kind)
        {
            case HzActKind.FipAssign:
                ActTitle = "Route " + f.DisplayName;
                ActText = $"The server you pick answers on {f.Ip}. Routing it elsewhere takes seconds, which is what makes it a failover address.";
                ActNote = "The server also has to be told about the address in its own network settings.";
                ActHasPick = true;
                ActPickLabel = "Server";
                foreach (var s in Servers) ActPickOptions.Add(new HzOption(s.Id.ToString(CultureInfo.InvariantCulture), s.Name, s.Location));
                ActPickOptions.Add(new HzOption(string.Empty, "Park it", "routed to no server"));
                ActPick = ActPickOptions.FirstOrDefault(o => o.Value == (f.ServerId ?? 0).ToString(CultureInfo.InvariantCulture))
                          ?? ActPickOptions[^1];
                ActButton = "Route it";
                break;

            case HzActKind.FipEdit:
                ActTitle = "Rename " + f.DisplayName;
                ActText = "The name and description are Hetzner's labels for the address. The address itself doesn't change.";
                ActHasText = true;
                ActTextRequired = true;
                ActTextLabel = "Name";
                ActTextHint = "letters, digits, '-' and '.'";
                ActTextValue = f.Name;
                ActTextMax = 80;
                ActHasText2 = true;
                ActText2Label = "Description";
                ActText2Hint = "Optional";
                ActText2Value = f.Description;
                ActButton = "Save";
                break;

            case HzActKind.FipPtr:
                ActTitle = "Reverse DNS";
                ActText = "The name the address gives back when it is looked up the other way round. A mail server needs it to match its name.";
                ActHasPick = true;
                ActPickLabel = "Address";
                ActHasText = true;
                ActTextLabel = "Name";
                ActTextHint = "mail.example.com — empty puts Hetzner's own name back";
                ActTextMax = 253;
                ActButton = "Save";
                foreach (var ptr in f.Ptrs)
                {
                    if (ptr.Ip.Length == 0) continue;
                    ActPickOptions.Add(new HzOption(ptr.Ip, ptr.Ip, f.TypeText));
                    _ptrNow[ptr.Ip] = ptr.Name;
                }
                if (f.FirstAddress is { Length: > 0 } first && !_ptrNow.ContainsKey(first))
                {
                    ActPickOptions.Add(new HzOption(first, first, f.TypeText));
                    _ptrNow[first] = string.Empty;
                }
                if (ActPickOptions.Count > 0) ActPick = ActPickOptions[0];
                else ActNote = "This address can't be named.";
                break;

            case HzActKind.FipProtect:
                ActTitle = "Protection";
                ActText = $"While it is on, Hetzner refuses to delete {f.DisplayName} everywhere, the Console included.";
                ActHasSwitch = true;
                ActSwitchText = "Refuse to delete this address";
                ActSwitch = f.ProtectDelete;
                ActButton = "Save";
                break;

            case HzActKind.FipDelete:
                ActTitle = "Delete " + f.DisplayName;
                ActText = $"{f.Ip} goes back to Hetzner and someone else can be given it. Anything pointing at it stops working.";
                ActNote = f.ProtectDelete ? $"{f.DisplayName} is protected from deletion. Turn that off under Protection first." : string.Empty;
                ActConfirmTarget = f.DisplayName;
                ActButton = "Delete";
                ActIsDanger = true;
                break;
        }
    }

    /// <summary>The request the filled form makes, or null with <see cref="ActError"/> set when it doesn't add up.</summary>
    private HzCall? FloatingIpCall(HzActKind kind)
    {
        if (kind == HzActKind.FipCreate)
        {
            string type = ActPick?.Value ?? string.Empty;
            if (type is not ("ipv4" or "ipv6")) { ActError = "Choose IPv4 or IPv6."; return null; }
            string location = ActPick2?.Value ?? string.Empty;
            if (!HetznerApi.IsResourceName(location)) { ActError = "Choose a home location."; return null; }
            var body = new JsonObject { ["type"] = type, ["home_location"] = location };
            string name = ActTextValue.Trim();
            if (name.Length > 0)
            {
                if (!HetznerApi.IsServerName(name)) { ActError = "A name is made of letters, digits, '-' and '.'."; return null; }
                body["name"] = name;
            }
            string note = ActText2Value.Trim();
            if (note.Length > 0) body["description"] = HetznerApi.Clip(note, 160);
            return new HzCall("POST", "/floating_ips", body,
                "Creating the address…", "create the floating IP",
                $"A new {(type == "ipv6" ? "IPv6" : "IPv4")} floating IP is ready.");
        }

        if (SelectedFloatingIp is not { } f) return null;
        string p = HetznerApi.FloatingIpPath(f.Id);
        switch (kind)
        {
            case HzActKind.FipAssign:
            {
                string pick = ActPick?.Value ?? string.Empty;
                if (pick.Length == 0)
                    return new HzCall("POST", p + "/actions/unassign", null,
                        "Parking the address…", $"park {f.DisplayName}", $"{f.Ip} is routed to no server now.");
                if (!HetznerApi.TryParseId(pick, out long serverId)) { ActError = "Choose a server."; return null; }
                string name = Servers.FirstOrDefault(s => s.Id == serverId)?.Name ?? "the server";
                return new HzCall("POST", p + "/actions/assign", new JsonObject { ["server"] = serverId },
                    "Routing the address…", $"route {f.DisplayName} to {name}", $"{f.Ip} is routed to {name}.");
            }

            case HzActKind.FipEdit:
            {
                string name = ActTextValue.Trim();
                if (!HetznerApi.IsServerName(name)) { ActError = "A name is made of letters, digits, '-' and '.'."; return null; }
                var body = new JsonObject { ["name"] = name, ["description"] = HetznerApi.Clip(ActText2Value.Trim(), 160) };
                return new HzCall("PUT", p, body, "Saving…", $"rename {f.DisplayName}", $"Saved as {name}.");
            }

            case HzActKind.FipPtr:
            {
                if (PtrBody(out var body, out string ip, out string shown) is not { } done) return null;
                return new HzCall("POST", p + "/actions/change_dns_ptr", body,
                    $"Setting the reverse DNS of {ip}…", $"set the reverse DNS of {ip}", shown + done);
            }

            case HzActKind.FipProtect:
                return new HzCall("POST", p + "/actions/change_protection", new JsonObject { ["delete"] = ActSwitch },
                    "Saving the protection…", $"change the protection of {f.DisplayName}",
                    ActSwitch ? $"{f.DisplayName} is protected from deletion." : $"{f.DisplayName} is no longer protected.");

            case HzActKind.FipDelete:
                return new HzCall("DELETE", p, null,
                    "Deleting the address…", $"delete {f.DisplayName}", $"{f.Ip} was given back to Hetzner.");

            default:
                return null;
        }
    }

    private async Task RunFloatingIpActAsync(HzActKind kind)
    {
        if (Api() is not { } api) return;
        long id = SelectedFloatingIp?.Id ?? 0;
        if (FloatingIpCall(kind) is not { } call) return;
        bool ok = await RunCallAsync(api, call, "floating_ips");
        if (!ok) return;
        // the new address, so the list can open on it
        long made = kind == HzActKind.FipCreate && CfJson.Long(_actAnswer?["floating_ip"]?["id"]) is long n && HetznerApi.IsId(n) ? n : 0;
        CloseAct();
        // a new or deleted address changes the list; the rest only change one row
        if (kind is HzActKind.FipCreate or HzActKind.FipDelete)
        {
            await LoadFloatingIpsAsync(quiet: true);
            if (made > 0 && FloatingIps.FirstOrDefault(f => f.Id == made) is { } fresh) SelectedFloatingIp = fresh;
        }
        else if (HetznerApi.IsId(id)) await RefreshFloatingIpAsync(id);
    }
}
