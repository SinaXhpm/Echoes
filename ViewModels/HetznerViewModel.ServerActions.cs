using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Echoes.Helpers;
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Text.Json.Nodes;
using System.Threading.Tasks;

namespace Echoes.ViewModels;

/// <summary>What the action form is open for.</summary>
public enum HzActKind
{
    None,
    /// <summary>Move the server to another server type (change_type).</summary>
    Rescale,
    /// <summary>Turn the rescue system on or off (enable_rescue / disable_rescue).</summary>
    Rescue,
    /// <summary>Set a new root password (reset_password).</summary>
    Password,
    /// <summary>Change the server's name.</summary>
    Rename,
    /// <summary>Set an address's reverse DNS (change_dns_ptr).</summary>
    Ptr,
    /// <summary>Refuse deletion or a rebuild (change_protection).</summary>
    Protect,
    /// <summary>Hetzner's daily backups (enable_backup / disable_backup).</summary>
    Backups,
    /// <summary>Put an install image in the virtual drive, or take it out (attach_iso / detach_iso).</summary>
    Iso,
    /// <summary>Copy the disk into an image (create_image).</summary>
    Snapshot,
    /// <summary>Wipe the disk and install an image (rebuild).</summary>
    Rebuild,
    /// <summary>Delete the server.</summary>
    Delete,
    /// <summary>Make a new floating IP.</summary>
    FipCreate,
    /// <summary>Route a floating IP to a server, or park it (assign / unassign).</summary>
    FipAssign,
    /// <summary>Change a floating IP's name and description.</summary>
    FipEdit,
    /// <summary>Set a floating IP's reverse DNS.</summary>
    FipPtr,
    /// <summary>Refuse to delete a floating IP.</summary>
    FipProtect,
    /// <summary>Delete a floating IP.</summary>
    FipDelete,
}

/// <summary>One request an action makes, with the words for the screen around it.</summary>
/// <param name="Method">"POST", "PUT" or "DELETE".</param>
/// <param name="Step">What shows while it runs ("Rescaling web-1…").</param>
/// <param name="Doing">What a failure says it couldn't do ("rescale web-1").</param>
/// <param name="Done">The status line after it worked.</param>
internal sealed record HzCall(string Method, string Path, JsonNode? Body, string Step, string Doing, string Done);

/// <summary>
/// Everything a server or a floating IP can be asked to do beyond power: rescale, rescue, a new root password, rename,
/// reverse DNS, protection, backups, ISO, snapshot, rebuild and delete, plus the floating IP's own actions.
///
/// They all share one form. Each action says which slots that form shows (a picker, a second picker, SSH keys, one or
/// two text boxes, one or two switches, a name to type for the dangerous ones) and what the words around them are, so
/// there is one piece of markup and one code path instead of a dialog each. <see cref="ServerCall"/> turns the filled
/// form into the request; a running one is followed to its end like a power action, then the server is read again.
///
/// A new root password (reset_password, enable_rescue, rebuild) is shown once, in the form, and copied from there. It is
/// never written to the status line, the store or the crash log.
/// </summary>
public partial class HetznerViewModel
{
    // ---------- what the form is, and what it shows ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsActOpen), nameof(IsOverlayOpen), nameof(CanRunAct))]
    private HzActKind _actKind;

    public bool IsActOpen => ActKind != HzActKind.None;

    [ObservableProperty] private string _actTitle = string.Empty;
    /// <summary>What the action does, in plain words.</summary>
    [ObservableProperty] private string _actText = string.Empty;
    /// <summary>A warning above the form ("the server must be off"), "" when there is none.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasActNote))]
    private string _actNote = string.Empty;
    public bool HasActNote => ActNote.Length > 0;

    [ObservableProperty] private string _actButton = "Apply";
    /// <summary>The confirm button is the red one (it loses data or costs money).</summary>
    [ObservableProperty] private bool _actIsDanger;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasActError))]
    private string _actError = string.Empty;
    public bool HasActError => ActError.Length > 0;

    /// <summary>The choices are being read from Hetzner.</summary>
    [ObservableProperty] private bool _actLoading;

    /// <summary>It worked and left something to read (a root password): the form is replaced by the result.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRunAct))]
    private bool _actDone;

    // the picker, a second picker, and SSH keys to tick
    public ObservableCollection<HzOption> ActPickOptions { get; } = new();
    public ObservableCollection<HzOption> ActPick2Options { get; } = new();
    public ObservableCollection<HzPick> ActKeys { get; } = new();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRunAct))]
    private bool _actHasPick;
    [ObservableProperty] private string _actPickLabel = string.Empty;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRunAct))]
    private HzOption? _actPick;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRunAct))]
    private bool _actHasPick2;
    [ObservableProperty] private string _actPick2Label = string.Empty;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRunAct))]
    private HzOption? _actPick2;

    [ObservableProperty] private bool _actHasKeys;
    [ObservableProperty] private string _actKeysLabel = string.Empty;

    // one or two text boxes
    [ObservableProperty] private bool _actHasText;
    [ObservableProperty] private string _actTextLabel = string.Empty;
    [ObservableProperty] private string _actTextHint = string.Empty;
    [ObservableProperty] private int _actTextMax = 160;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRunAct))]
    private string _actTextValue = string.Empty;
    /// <summary>The text box can't be left empty.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRunAct))]
    private bool _actTextRequired;

    [ObservableProperty] private bool _actHasText2;
    [ObservableProperty] private string _actText2Label = string.Empty;
    [ObservableProperty] private string _actText2Hint = string.Empty;
    [ObservableProperty] private int _actText2Max = 160;
    [ObservableProperty] private string _actText2Value = string.Empty;

    // one or two switches
    [ObservableProperty] private bool _actHasSwitch;
    [ObservableProperty] private string _actSwitchText = string.Empty;
    [ObservableProperty] private bool _actSwitch;
    [ObservableProperty] private bool _actHasSwitch2;
    [ObservableProperty] private string _actSwitch2Text = string.Empty;
    [ObservableProperty] private bool _actSwitch2;

    /// <summary>The name the user has to type to confirm; "" when the action doesn't ask for one.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ActNeedsTyping), nameof(ActTypeHint), nameof(CanRunAct))]
    private string _actConfirmTarget = string.Empty;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRunAct))]
    private string _actConfirmTyped = string.Empty;
    public bool ActNeedsTyping => ActConfirmTarget.Length > 0;
    public string ActTypeHint => ActNeedsTyping ? $"Type {ActConfirmTarget} to confirm" : string.Empty;

    /// <summary>A root password Hetzner returned, shown once. Never logged or stored.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasActSecret))]
    private string _actSecret = string.Empty;
    public bool HasActSecret => ActSecret.Length > 0;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRunAct))]
    private bool _isActRunning;
    [ObservableProperty] private string _actStep = string.Empty;
    [ObservableProperty] private int _actProgress;

    public bool CanRunAct
    {
        get
        {
            if (IsActRunning || ActDone || ActKind == HzActKind.None) return false;
            if (ActNeedsTyping && !string.Equals(ActConfirmTyped.Trim(), ActConfirmTarget, StringComparison.Ordinal)) return false;
            if (ActHasPick && ActPick is null) return false;
            if (ActHasPick2 && ActPick2 is null) return false;
            if (ActTextRequired && ActTextValue.Trim().Length == 0) return false;
            return true;
        }
    }

    // the form's generation: a close or another action makes a late answer of the previous one land nowhere
    private int _actRun;
    private int _actLoads;
    // what each address answers with now, so picking an address fills the name box with it
    private readonly Dictionary<string, string> _ptrNow = new(StringComparer.OrdinalIgnoreCase);
    // choices read from Hetzner, kept for the session (the key holds what they were filtered by)
    private readonly Dictionary<string, List<HzOption>> _optionCache = new(StringComparer.Ordinal);
    // what the last action that worked answered, for the id of a thing it made (never a password: that goes to ActSecret)
    private JsonNode? _actAnswer;

    partial void OnActPickChanged(HzOption? value)
    {
        // the reverse DNS form: the name box follows the address
        if (ActKind is HzActKind.Ptr or HzActKind.FipPtr)
            ActTextValue = value is { } o && _ptrNow.TryGetValue(o.Value, out var name) ? name : string.Empty;
    }

    // ---------- opening and closing ----------

    /// <summary>The action names the menus pass ("Rescale", "Rescue", …); anything else opens nothing.</summary>
    internal static HzActKind ParseAct(string? name) => name switch
    {
        "Rescale" => HzActKind.Rescale,
        "Rescue" => HzActKind.Rescue,
        "Password" => HzActKind.Password,
        "Rename" => HzActKind.Rename,
        "Ptr" => HzActKind.Ptr,
        "Protect" => HzActKind.Protect,
        "Backups" => HzActKind.Backups,
        "Iso" => HzActKind.Iso,
        "Snapshot" => HzActKind.Snapshot,
        "Rebuild" => HzActKind.Rebuild,
        "Delete" => HzActKind.Delete,
        "FipCreate" => HzActKind.FipCreate,
        "FipAssign" => HzActKind.FipAssign,
        "FipEdit" => HzActKind.FipEdit,
        "FipPtr" => HzActKind.FipPtr,
        "FipProtect" => HzActKind.FipProtect,
        "FipDelete" => HzActKind.FipDelete,
        _ => HzActKind.None,
    };

    internal static bool IsServerAct(HzActKind k) => k is >= HzActKind.Rescale and <= HzActKind.Delete;

    [RelayCommand]
    private void OpenAct(string? name)
    {
        var kind = ParseAct(name);
        if (kind == HzActKind.None) return;
        if (IsServerAct(kind) && SelectedServer is null) { SetError("Choose a server first."); return; }
        if (!IsServerAct(kind) && kind != HzActKind.FipCreate && SelectedFloatingIp is null) { SetError("Choose a floating IP first."); return; }
        ResetAct();
        ActKind = kind;
        if (IsServerAct(kind)) SetupServerAct(kind, SelectedServer!);
        else SetupFloatingIpAct(kind);
    }

    [RelayCommand]
    private void CloseAct() => ResetAct();

    /// <summary>Empty the form (and forget any password it was showing).</summary>
    private void ResetAct()
    {
        _actRun++;
        _actLoads = 0;
        _actAnswer = null;
        _ptrNow.Clear();
        ActKind = HzActKind.None;
        ActTitle = ActText = ActNote = ActError = ActStep = string.Empty;
        ActButton = "Apply";
        ActIsDanger = false;
        ActLoading = false;
        ActDone = false;
        IsActRunning = false;
        ActProgress = 0;
        ActPickOptions.Clear();
        ActPick2Options.Clear();
        ActKeys.Clear();
        ActPick = null;
        ActPick2 = null;
        ActHasPick = ActHasPick2 = ActHasKeys = false;
        ActPickLabel = ActPick2Label = ActKeysLabel = string.Empty;
        ActHasText = ActHasText2 = ActTextRequired = false;
        ActTextLabel = ActTextHint = ActTextValue = string.Empty;
        ActText2Label = ActText2Hint = ActText2Value = string.Empty;
        ActTextMax = ActText2Max = 160;
        ActHasSwitch = ActHasSwitch2 = ActSwitch = ActSwitch2 = false;
        ActSwitchText = ActSwitch2Text = string.Empty;
        ActConfirmTarget = ActConfirmTyped = string.Empty;
        ActSecret = string.Empty;
    }

    [RelayCommand]
    private async Task CopySecret()
    {
        if (ActSecret.Length == 0) return;
        await ClipboardHelper.SetTextAsync(ActSecret);
        SetStatus("Password copied. Keep it somewhere safe: Hetzner shows it once.");
    }

    // ---------- the server's actions: what the form shows ----------

    private void SetupServerAct(HzActKind kind, HzServer s)
    {
        switch (kind)
        {
            case HzActKind.Rescale:
                ActTitle = "Rescale " + s.Name;
                ActText = "Move the server to another type. The disk keeps what is on it; Hetzner bills the new type by the hour from now on.";
                if (!s.IsOff) ActNote = $"{s.Name} is {s.StatusText.ToLowerInvariant()}. Hetzner only rescales a server that is off, so power it off first.";
                ActHasPick = true;
                ActPickLabel = "New type";
                ActHasSwitch = true;
                ActSwitchText = "Grow the disk as well — this cannot be undone: the server can never move back to a smaller type";
                ActButton = "Rescale";
                FillTypes(s);
                break;

            case HzActKind.Rescue when s.Rescue:
                ActTitle = "Turn off the rescue system";
                ActText = $"{s.Name} starts from its own disk again at the next restart.";
                ActButton = "Turn off";
                break;

            case HzActKind.Rescue:
                ActTitle = "Rescue system";
                ActText = $"{s.Name} starts a small Linux over the network instead of its own system, with the disk left unmounted: use it to repair a system that won't boot. Hetzner gives it a root password, shown here once.";
                ActNote = "It only starts after a restart. Turn it on, then reboot.";
                ActHasPick = true;
                ActPickLabel = "System";
                ActHasKeys = true;
                ActKeysLabel = "SSH keys to let in (optional)";
                ActButton = "Turn on";
                ActPickOptions.Add(new HzOption("linux64", "Linux 64-bit", "the usual choice"));
                ActPickOptions.Add(new HzOption("linux32", "Linux 32-bit"));
                ActPick = ActPickOptions[0];
                FillSshKeys();
                break;

            case HzActKind.Password:
                ActTitle = "Reset the root password";
                ActText = $"Hetzner sets a new root password on {s.Name} and shows it here once. It does this through the qemu guest agent, which Hetzner's own images have.";
                ActNote = s.IsOff ? $"{s.Name} is off. Power it on first: the agent has to be running." : string.Empty;
                ActButton = "Reset the password";
                ActIsDanger = true;
                break;

            case HzActKind.Rename:
                ActTitle = "Rename " + s.Name;
                ActText = "The name Hetzner lists the server under. Addresses, reverse DNS and everything on the disk stay as they are.";
                ActHasText = true;
                ActTextRequired = true;
                ActTextLabel = "Name";
                ActTextHint = "letters, digits, '-' and '.'";
                ActTextValue = s.Name;
                ActTextMax = 253;
                ActButton = "Rename";
                break;

            case HzActKind.Ptr:
                ActTitle = "Reverse DNS";
                ActText = "The name an address gives back when it is looked up the other way round. Mail servers check it, so a mail host needs it to match its name.";
                ActHasPick = true;
                ActPickLabel = "Address";
                ActHasText = true;
                ActTextLabel = "Name";
                ActTextHint = "mail.example.com — empty puts Hetzner's own name back";
                ActTextMax = 253;
                ActButton = "Save";
                FillServerAddresses(s);
                break;

            case HzActKind.Protect:
                ActTitle = "Protection";
                ActText = $"While it is on, Hetzner refuses the action for {s.Name} everywhere, the Console included.";
                ActHasSwitch = true;
                ActSwitchText = "Refuse to delete this server";
                ActSwitch = s.ProtectDelete;
                ActHasSwitch2 = true;
                ActSwitch2Text = "Refuse to rebuild this server";
                ActSwitch2 = s.ProtectRebuild;
                ActButton = "Save";
                break;

            case HzActKind.Backups when s.HasBackups:
                ActTitle = "Turn off backups";
                ActText = $"Hetzner stops taking daily backups of {s.Name} and deletes the ones it holds.";
                ActButton = "Turn off";
                ActIsDanger = true;
                break;

            case HzActKind.Backups:
                ActTitle = "Turn on backups";
                ActText = $"Hetzner keeps seven daily backups of {s.Name} and picks the hour itself. It adds 20% to the server's price.";
                ActButton = "Turn on";
                break;

            case HzActKind.Iso when s.HasIso:
                ActTitle = "Eject the ISO";
                ActText = $"{s.Iso} leaves the virtual drive, so {s.Name} starts from its own disk at the next restart.";
                ActButton = "Eject";
                break;

            case HzActKind.Iso:
                ActTitle = "Insert an ISO";
                ActText = "Hetzner puts an install image in the server's virtual drive. The server boots from it at its next restart.";
                ActHasPick = true;
                ActPickLabel = "Image";
                ActButton = "Insert";
                FillIsos(s);
                break;

            case HzActKind.Snapshot:
                ActTitle = "Take a snapshot";
                ActText = $"A copy of {s.Name}'s disk that a new server can be built from. Hetzner bills snapshots per GB a month and keeps them until you delete them.";
                ActNote = s.IsOff ? string.Empty : "A snapshot of a running server can catch a half-written file. Shut it down first for a clean one.";
                ActHasText = true;
                ActTextLabel = "Description";
                ActTextHint = "Optional";
                ActButton = "Take it";
                break;

            case HzActKind.Rebuild:
                ActTitle = "Rebuild " + s.Name;
                ActText = "Hetzner wipes the disk and installs the image you pick. Everything on the server is lost; its addresses and its name stay. You get a new root password, shown here once.";
                ActNote = s.ProtectRebuild ? $"{s.Name} is protected from rebuilds. Turn that off under Protection first." : string.Empty;
                ActHasPick = true;
                ActPickLabel = "Image";
                ActConfirmTarget = s.Name;
                ActButton = "Rebuild";
                ActIsDanger = true;
                FillImages(s);
                break;

            case HzActKind.Delete:
                ActTitle = "Delete " + s.Name;
                ActText = "The server and its disk are gone for good. Snapshots, backups and floating IPs you made stay in the project.";
                ActNote = s.ProtectDelete ? $"{s.Name} is protected from deletion. Turn that off under Protection first." : string.Empty;
                ActConfirmTarget = s.Name;
                ActButton = "Delete";
                ActIsDanger = true;
                break;
        }
    }

    /// <summary>The addresses whose reverse DNS can be set, and what each answers with now.</summary>
    private void FillServerAddresses(HzServer s)
    {
        if (s.Ipv4.Length > 0)
        {
            ActPickOptions.Add(new HzOption(s.Ipv4, s.Ipv4, "IPv4"));
            _ptrNow[s.Ipv4] = s.Ipv4Ptr;
        }
        foreach (var ptr in s.Ipv6Ptrs)
        {
            if (ptr.Ip.Length == 0) continue;
            ActPickOptions.Add(new HzOption(ptr.Ip, ptr.Ip, "IPv6"));
            _ptrNow[ptr.Ip] = ptr.Name;
        }
        // the /64's ::1, when Hetzner hasn't named it yet
        if (s.Ipv6Host is { Length: > 0 } host && !_ptrNow.ContainsKey(host))
        {
            ActPickOptions.Add(new HzOption(host, host, "IPv6"));
            _ptrNow[host] = string.Empty;
        }
        if (ActPickOptions.Count > 0) ActPick = ActPickOptions[0];
        else ActNote = "This server has no address to name.";
    }

    // ---------- the server's actions: the request ----------

    /// <summary>The request the filled form makes, or null with <see cref="ActError"/> set when it doesn't add up.</summary>
    private HzCall? ServerCall(HzActKind kind, HzServer s)
    {
        string p = HetznerApi.ServerPath(s.Id);
        switch (kind)
        {
            case HzActKind.Rescale:
            {
                string type = ActPick?.Value ?? string.Empty;
                if (!HetznerApi.IsResourceName(type)) { ActError = "Choose a type."; return null; }
                return new HzCall("POST", p + "/actions/change_type",
                    new JsonObject { ["server_type"] = type, ["upgrade_disk"] = ActSwitch },
                    $"Rescaling {s.Name}…", $"rescale {s.Name}", $"{s.Name} is now {type.ToUpperInvariant()}.");
            }

            case HzActKind.Rescue when s.Rescue:
                return new HzCall("POST", p + "/actions/disable_rescue", null,
                    "Turning the rescue system off…", $"turn the rescue system off on {s.Name}",
                    $"The rescue system is off. {s.Name} starts from its own disk at the next restart.");

            case HzActKind.Rescue:
            {
                string type = ActPick?.Value ?? string.Empty;
                if (type is not ("linux64" or "linux32")) { ActError = "Choose a system."; return null; }
                var body = new JsonObject { ["type"] = type };
                var keys = new JsonArray();
                foreach (var pick in ActKeys)
                    if (pick.IsChosen && HetznerApi.TryParseId(pick.Option.Value, out long keyId))
                        keys.Add((JsonNode)JsonValue.Create(keyId)!);
                if (keys.Count > 0) body["ssh_keys"] = keys;
                return new HzCall("POST", p + "/actions/enable_rescue", body,
                    "Turning the rescue system on…", $"turn the rescue system on for {s.Name}",
                    $"The rescue system is ready. Restart {s.Name} to start it.");
            }

            case HzActKind.Password:
                return new HzCall("POST", p + "/actions/reset_password", null,
                    "Resetting the root password…", $"reset the root password on {s.Name}",
                    $"{s.Name} has a new root password.");

            case HzActKind.Rename:
            {
                string name = ActTextValue.Trim();
                if (!HetznerApi.IsServerName(name))
                    { ActError = "A name is made of letters, digits, '-' and '.', with up to 63 characters between dots, and no part may start or end with '-'."; return null; }
                if (name == s.Name) { ActError = "That is already its name."; return null; }
                return new HzCall("PUT", p, new JsonObject { ["name"] = name },
                    $"Renaming {s.Name}…", $"rename {s.Name}", $"{s.Name} is now called {name}.");
            }

            case HzActKind.Ptr:
            {
                if (PtrBody(out var body, out string ip, out string shown) is not { } done) return null;
                return new HzCall("POST", p + "/actions/change_dns_ptr", body,
                    $"Setting the reverse DNS of {ip}…", $"set the reverse DNS of {ip}", shown + done);
            }

            case HzActKind.Protect:
                return new HzCall("POST", p + "/actions/change_protection",
                    new JsonObject { ["delete"] = ActSwitch, ["rebuild"] = ActSwitch2 },
                    "Saving the protection…", $"change the protection of {s.Name}",
                    ActSwitch || ActSwitch2 ? $"{s.Name} is protected from {(ActSwitch && ActSwitch2 ? "deletion and rebuilds" : ActSwitch ? "deletion" : "rebuilds")}."
                                            : $"{s.Name} is no longer protected.");

            case HzActKind.Backups:
                return s.HasBackups
                    ? new HzCall("POST", p + "/actions/disable_backup", null,
                        "Turning backups off…", $"turn backups off for {s.Name}", $"Backups of {s.Name} are off.")
                    : new HzCall("POST", p + "/actions/enable_backup", null,
                        "Turning backups on…", $"turn backups on for {s.Name}", $"Backups of {s.Name} are on; Hetzner takes the first one within a day.");

            case HzActKind.Iso when s.HasIso:
                return new HzCall("POST", p + "/actions/detach_iso", null,
                    "Ejecting the ISO…", $"eject the ISO from {s.Name}", "The ISO was ejected.");

            case HzActKind.Iso:
            {
                string iso = ActPick?.Value ?? string.Empty;
                if (!HetznerApi.IsResourceName(iso)) { ActError = "Choose an image."; return null; }
                return new HzCall("POST", p + "/actions/attach_iso", new JsonObject { ["iso"] = iso },
                    "Inserting the ISO…", $"insert the ISO into {s.Name}",
                    "The ISO is in the drive. Restart the server to boot from it.");
            }

            case HzActKind.Snapshot:
            {
                var body = new JsonObject { ["type"] = "snapshot" };
                string note = ActTextValue.Trim();
                if (note.Length > 0) body["description"] = note;
                return new HzCall("POST", p + "/actions/create_image", body,
                    $"Taking a snapshot of {s.Name}…", $"take a snapshot of {s.Name}",
                    $"The snapshot of {s.Name} was taken. It is listed under Images in the Hetzner Console.");
            }

            case HzActKind.Rebuild:
            {
                string image = ActPick?.Value ?? string.Empty;
                if (!HetznerApi.IsResourceName(image)) { ActError = "Choose an image."; return null; }
                return new HzCall("POST", p + "/actions/rebuild", new JsonObject { ["image"] = image },
                    $"Rebuilding {s.Name}…", $"rebuild {s.Name}", $"{s.Name} was rebuilt.");
            }

            case HzActKind.Delete:
                return new HzCall("DELETE", p, null,
                    $"Deleting {s.Name}…", $"delete {s.Name}", $"{s.Name} was deleted.");

            default:
                return null;
        }
    }

    /// <summary>The change_dns_ptr body the reverse DNS form fills (both the server's and a floating IP's).</summary>
    private string? PtrBody(out JsonObject body, out string ip, out string shown)
    {
        body = new JsonObject();
        ip = ActPick?.Value ?? string.Empty;
        shown = string.Empty;
        if (!System.Net.IPAddress.TryParse(ip, out var parsed)) { ActError = "Choose an address."; return null; }
        ip = parsed.ToString();
        string name = ActTextValue.Trim();
        if (name.Length > 0 && !HetznerApi.IsPtrName(name))
            { ActError = "A reverse DNS name is a full host name, like mail.example.com."; return null; }
        body["ip"] = ip;
        body["dns_ptr"] = name.Length > 0 ? JsonValue.Create(name) : null;
        shown = ip;
        return name.Length > 0 ? $" now answers with {name}." : " is back to Hetzner's own name.";
    }

    // ---------- running ----------

    [RelayCommand]
    private async Task RunAct()
    {
        if (!CanRunAct) return;
        var kind = ActKind;
        if (IsServerAct(kind)) await RunServerActAsync(kind);
        else await RunFloatingIpActAsync(kind);
    }

    private async Task RunServerActAsync(HzActKind kind)
    {
        if (SelectedServer is not { } s || Api() is not { } api) return;
        if (IsPowerRunning)
        {
            ActError = "A power action is still running on this server. Wait for it to finish, then try again.";
            return;
        }
        if (ServerCall(kind, s) is not { } call) return;
        bool ok = await RunCallAsync(api, call, "servers");
        if (!ok) return;
        if (kind == HzActKind.Delete)
        {
            CloseAct();
            await LoadServersAsync();
            await LoadFloatingIpsAsync(quiet: true);   // the deleted server's floating IPs are parked now
            return;
        }
        await RefreshServerAsync(s.Id);
        if (!HasActSecret) CloseAct();
    }

    /// <summary>
    /// Send one request, follow the action it starts, and say how it went. True when it worked (the caller then reads
    /// what changed). A password in the answer is put in the form, never anywhere else.
    /// </summary>
    private async Task<bool> RunCallAsync(HetznerApi api, HzCall call, string resource)
    {
        var (ct, gen) = Session();
        int run = _actRun;
        ActError = string.Empty;
        IsActRunning = true;
        ActProgress = 0;
        ActStep = call.Step;
        BeginBusy();
        try
        {
            HzResponse r;
            try
            {
                r = call.Method switch
                {
                    "PUT" => await Task.Run(() => api.PutAsync(call.Path, call.Body ?? new JsonObject(), ct), ct),
                    "DELETE" => await Task.Run(() => api.DeleteAsync(call.Path, ct), ct),
                    _ => await Task.Run(() => api.PostAsync(call.Path, call.Body, ct), ct),
                };
            }
            catch (OperationCanceledException) { return false; }
            if (Stale(gen) || run != _actRun) return false;
            if (!r.Success)
            {
                ActError = r.Error;
                Report(r, call.Doing);
                return false;
            }
            WriteWorked();
            _actAnswer = r.Body;
            // read the password out before anything can await again, and keep it out of every log
            string secret = HetznerApi.Clip(CfJson.Str(r.Body?["root_password"]), 200);

            string note = string.Empty;
            if (HzAction.From(r.Body?["action"]) is { } action)
            {
                HzActionResult done;
                try
                {
                    done = await Task.Run(() => api.WaitActionAsync(resource, action, a => OnUi(() =>
                    {
                        if (Stale(gen) || run != _actRun) return;
                        ActProgress = a.Progress;
                    }), ct), ct);
                }
                catch (OperationCanceledException) { return false; }
                if (Stale(gen) || run != _actRun) return false;
                if (done.StillRunning) note = " Hetzner is still working on it; refresh in a moment.";
                else if (!done.Ok)
                {
                    ActError = done.Error;
                    SetError($"Couldn't {call.Doing}: {done.Error}");
                    return false;
                }
            }
            if (secret.Length > 0)
            {
                ActSecret = secret;
                ActDone = true;
            }
            SetStatus(call.Done + note);
            return true;
        }
        finally
        {
            if (!Stale(gen) && run == _actRun)
            {
                IsActRunning = false;
                ActStep = string.Empty;
            }
            EndBusy(gen);
        }
    }

    // ---------- the choices, read from Hetzner once per session ----------

    private void FillTypes(HzServer s)
    {
        string arch = s.Architecture.Length > 0 ? s.Architecture : "x86";
        string loc = s.LocationCode;
        BeginActLoad();
        Fire(() => FillPickAsync($"server_types:{arch}:{loc}", "/server_types", "server_types",
            n => TypeOption(n, arch, loc, s.TypeKey), slot: 0, what: "server types"), "load the server types");
    }

    private void FillIsos(HzServer s)
    {
        string arch = s.Architecture.Length > 0 ? s.Architecture : "x86";
        BeginActLoad();
        Fire(() => FillPickAsync("isos:" + arch, "/isos", "isos", n => IsoOption(n, arch), slot: 0, what: "ISOs", maxPages: 6),
            "load the ISOs");
    }

    private void FillImages(HzServer s)
    {
        string arch = s.Architecture.Length > 0 ? s.Architecture : "x86";
        BeginActLoad();
        Fire(() => FillPickAsync("images:" + arch, "/images?status=available&architecture=" + arch, "images",
            ImageOption, slot: 0, what: "images", maxPages: 6), "load the images");
    }

    private void FillSshKeys()
    {
        BeginActLoad();
        Fire(() => FillPickAsync("ssh_keys", "/ssh_keys", "ssh_keys", KeyOption, slot: 2, what: "SSH keys"), "load the SSH keys");
    }

    private void FillLocations()
    {
        BeginActLoad();
        Fire(() => FillPickAsync("locations", "/locations", "locations", LocationOption, slot: 1, what: "locations"), "load the locations");
    }

    private void BeginActLoad()
    {
        _actLoads++;
        ActLoading = true;
    }

    private void EndActLoad(int run)
    {
        if (run != _actRun) return;
        _actLoads = Math.Max(0, _actLoads - 1);
        ActLoading = _actLoads > 0;
    }

    /// <summary>
    /// Read a list endpoint into one of the form's three choice slots (0 the picker, 1 the second picker, 2 the SSH
    /// keys), keeping it for the session. An answer that arrives after the form closed lands nowhere.
    /// </summary>
    private async Task FillPickAsync(string cacheKey, string path, string listKey, Func<JsonNode, HzOption?> map,
                                     int slot, string what, int maxPages = 100)
    {
        int run = _actRun;
        if (_optionCache.TryGetValue(cacheKey, out var cached)) { ShowOptions(cached, slot, run); return; }
        if (Api() is not { } api) { EndActLoad(run); return; }
        var (ct, gen) = Session();
        HzListResponse r;
        try { r = await Task.Run(() => api.GetAllAsync(path, listKey, ct, maxPages: maxPages), ct); }
        catch (OperationCanceledException) { return; }
        if (Stale(gen) || run != _actRun) return;
        if (!r.Success)
        {
            EndActLoad(run);
            ActError = $"Couldn't load the {what}: {r.Error}";
            if (r.ReadOnly) MarkReadOnly(true);
            if (r.AuthFailed) ConnectProblem = "auth";
            return;
        }
        var list = new List<HzOption>();
        foreach (var n in r.Items)
            if (map(n) is { } option) list.Add(option);
        _optionCache[cacheKey] = list;
        ShowOptions(list, slot, run);
    }

    private void ShowOptions(List<HzOption> list, int slot, int run)
    {
        if (run != _actRun) return;
        if (slot == 2)
        {
            ActKeys.Clear();
            foreach (var o in list) ActKeys.Add(new HzPick(o));
            if (list.Count == 0) ActKeysLabel = "No SSH keys in this project";
        }
        else
        {
            var target = slot == 1 ? ActPick2Options : ActPickOptions;
            target.Clear();
            foreach (var o in list) target.Add(o);
            if (list.Count == 0) ActError = "Hetzner offered nothing to choose from here.";
            else if (slot == 1 && ActPick2 is null) ActPick2 = target[0];
        }
        EndActLoad(run);
    }

    // ---------- turning one answer into one choice ----------

    private static HzOption? TypeOption(JsonNode n, string arch, string locationCode, string currentType)
    {
        if (n is not JsonObject o) return null;
        string name = CfJson.Str(o["name"]);
        if (!HetznerApi.IsResourceName(name) || name == currentType) return null;
        // x86 and arm servers can't move to each other's types
        if (CfJson.Str(o["architecture"]) is { Length: > 0 } a && a != arch) return null;
        if (o["deprecation"] is JsonObject || CfJson.Bool(o["deprecated"])) return null;

        var parts = new List<string>();
        if (Count(o["cores"]) is { } cores) parts.Add(cores + " vCPU");
        if (Count(o["memory"]) is { } memory) parts.Add(memory + " GB");
        if (Count(o["disk"]) is { } disk) parts.Add(disk + " GB disk");
        string cpu = CfJson.Str(o["cpu_type"]);
        if (cpu is "dedicated" or "shared") parts.Add(cpu);
        if (MonthlyPrice(o["prices"], locationCode) is { } price) parts.Add(price);
        return new HzOption(name, name.ToUpperInvariant(), string.Join(" · ", parts));
    }

    private static HzOption? IsoOption(JsonNode n, string arch)
    {
        if (n is not JsonObject o) return null;
        string name = CfJson.Str(o["name"]);
        if (!HetznerApi.IsResourceName(name)) return null;
        // null means it suits any architecture
        if (CfJson.Str(o["architecture"]) is { Length: > 0 } a && a != arch) return null;
        string text = HetznerApi.Clip(CfJson.Str(o["description"]), 90);
        return new HzOption(name, text.Length > 0 ? text : name, CfJson.Str(o["type"]) == "private" ? "yours" : string.Empty);
    }

    private static HzOption? ImageOption(JsonNode n)
    {
        if (n is not JsonObject o) return null;
        string type = CfJson.Str(o["type"]);
        if (type == "backup") return null;   // a backup belongs to its own server, not to a rebuild
        string name = CfJson.Str(o["name"]);
        // a snapshot has no name: Hetzner takes its id instead
        string value = HetznerApi.IsResourceName(name) ? name
            : CfJson.Long(o["id"]) is long id && HetznerApi.IsId(id) ? id.ToString(CultureInfo.InvariantCulture)
            : string.Empty;
        if (value.Length == 0) return null;
        string text = HetznerApi.Clip(CfJson.Str(o["description"]), 90);
        if (text.Length == 0) text = value;
        string kind = type switch { "snapshot" => "snapshot", "app" => "app", "system" => "system", _ => string.Empty };
        if (Count(o["disk_size"]) is { } size) kind = kind.Length > 0 ? $"{kind} · needs {size} GB" : $"needs {size} GB";
        return new HzOption(value, text, kind);
    }

    private static HzOption? KeyOption(JsonNode n)
    {
        if (n is not JsonObject o || CfJson.Long(o["id"]) is not long id || !HetznerApi.IsId(id)) return null;
        string name = HetznerApi.Clip(CfJson.Str(o["name"]), 80);
        return new HzOption(id.ToString(CultureInfo.InvariantCulture), name.Length > 0 ? name : "key " + id,
            HetznerApi.Clip(CfJson.Str(o["fingerprint"]), 60));
    }

    private static HzOption? LocationOption(JsonNode n)
    {
        if (n is not JsonObject o) return null;
        string name = CfJson.Str(o["name"]);
        if (!HetznerApi.IsResourceName(name)) return null;
        string city = HetznerApi.Clip(CfJson.Str(o["city"]), 60), country = HetznerApi.Clip(CfJson.Str(o["country"]), 8);
        string text = city.Length > 0 ? city : name;
        return new HzOption(name, text, country.Length > 0 ? $"{name.ToUpperInvariant()} · {country}" : name.ToUpperInvariant());
    }

    /// <summary>A whole-ish number from the answer, for the specs in a choice's second line.</summary>
    private static string? Count(JsonNode? n)
    {
        if (n is not JsonValue v || v.GetValueKind() != System.Text.Json.JsonValueKind.Number || !v.TryGetValue(out double d)
            || !double.IsFinite(d) || d < 0 || d > 1e7) return null;
        return d.ToString("0.##", CultureInfo.InvariantCulture);
    }

    /// <summary>The monthly gross price at this location, as "€12.49/mo"; null when the answer doesn't give one.</summary>
    private static string? MonthlyPrice(JsonNode? prices, string locationCode)
    {
        if (prices is not JsonArray arr || locationCode.Length == 0) return null;
        foreach (var p in arr)
        {
            if (CfJson.Str(p?["location"]) != locationCode) continue;
            string gross = CfJson.Str(p?["price_monthly"]?["gross"]);
            if (gross.Length == 0 || gross.Length > 24) return null;
            if (!decimal.TryParse(gross, NumberStyles.Number, CultureInfo.InvariantCulture, out decimal value)
                || value < 0 || value > 1_000_000) return null;
            return "€" + value.ToString("0.00", CultureInfo.InvariantCulture) + "/mo";
        }
        return null;
    }
}
