using Echoes.Helpers;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;

namespace Echoes.ViewModels;

// Rules → Settings. Both endpoints take any Rulesets permission; Zone → Zone WAF : Edit is the one the WAF rules need anyway.
//   Managed Transforms: GET / PATCH /zones/{id}/managed_headers
//       {"managed_request_headers": [{"id", "enabled"}], "managed_response_headers": […]}: only the ones sent change;
//       the answer lists the zone's transforms, each with has_conflict / conflicts_with
//   URL normalization:  GET / PUT /zones/{id}/url_normalization {"scope": none | incoming | both, "type": cloudflare | rfc3986}
//       (both fields on every PUT)
public partial class CloudflareViewModel
{
    private const string RequestHeadersKey = "managed_request_headers", ResponseHeadersKey = "managed_response_headers";

    /// <summary>One Managed Transform as the API lists it.</summary>
    internal sealed record CfManagedHeader(string Id, bool Enabled, bool HasConflict, IReadOnlyList<string> ConflictsWith);

    private void WireTransforms(CfZone zone, CfTransforms t)
    {
        t.NormalizeScope.Apply = (s, v) => SetUrlNormalizationAsync(zone, t, s, v);
        t.NormalizeType.Apply = (s, v) => SetUrlNormalizationAsync(zone, t, s, v);
    }

    // ---------- loading ----------

    private async Task EnsureTransformsAsync(CfZone zone, bool force)
    {
        var t = ExtrasFor(zone).Transforms;
        if (t.IsLoading || (t.IsLoaded && !force) || t.AllRows.Any(r => r.IsBusy)) return;
        var api = Api(out string error);
        if (api is null) { t.Error = error; return; }
        int session = _sessionGen;
        t.IsLoading = true;
        CfResponse headers, normalize;
        try
        {
            var headersTask = api.GetAsync(CloudflareApi.ZonePath(zone.Id) + "/managed_headers", CfPermission.ZoneWaf, _sessionCts.Token);
            var normalizeTask = api.GetAsync(CloudflareApi.ZonePath(zone.Id) + "/url_normalization", CfPermission.ZoneWaf, _sessionCts.Token);
            await Task.WhenAll(headersTask, normalizeTask);
            headers = headersTask.Result;
            normalize = normalizeTask.Result;
        }
        catch (OperationCanceledException) { return; }
        finally
        {
            if (session == _sessionGen) t.IsLoading = false;
        }
        if (session != _sessionGen) return;

        // both refused (usually the permission): one message for the tab
        if (!headers.Success && !normalize.Success)
        {
            t.Error = LoadProblem("These settings need", "Couldn't read the rules settings: ", headers.Denied, headers.Error,
                                  CfPermission.ZoneWaf);
            t.IsLoaded = true;
            return;
        }
        t.Error = string.Empty;
        LoadHeaders(zone, t, headers);
        LoadNormalization(t, normalize);
        t.IsLoaded = true;
    }

    private void LoadHeaders(CfZone zone, CfTransforms t, CfResponse r)
    {
        t.RequestRows.Clear();
        t.ResponseRows.Clear();
        t.Conflicts.Clear();
        if (!r.Success || r.Result is not JsonObject o)
        {
            t.HeadersError = "Couldn't read the Managed Transforms: " + (r.Success ? "unexpected answer" : r.Error);
            t.HasRequest = t.HasResponse = false;
            return;
        }
        t.HeadersError = string.Empty;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (key, rows, response) in new[] { (RequestHeadersKey, t.RequestRows, false), (ResponseHeadersKey, t.ResponseRows, true) })
        {
            foreach (var h in ParseManagedHeaders(o[key]))
            {
                if (!seen.Add(h.Id)) continue;   // listed twice: the first one counts
                var (title, description) = ManagedHeaderText(h.Id);
                var s = new CfSetting(h.Id, title, description, CfSettingKind.Toggle) { OnValue = "true", OffValue = "false" };
                s.Explain = st => t.Conflicts.TryGetValue(st.Id, out var note) ? note : string.Empty;
                s.Apply = (st, v) => SetManagedHeaderAsync(zone, t, st, v, response);
                SetConflict(t, h);
                s.LoadValue(h.Enabled ? "true" : "false");
                rows.Add(s);
            }
        }
        t.HasRequest = t.RequestRows.Count > 0;
        t.HasResponse = t.ResponseRows.Count > 0;
    }

    private static void LoadNormalization(CfTransforms t, CfResponse r)
    {
        string? scope = CfJson.StrOrNull(r.Result?["scope"]), type = CfJson.StrOrNull(r.Result?["type"]);
        if (r.Success && scope != null && type != null && IsWord(scope) && IsWord(type))
        {
            t.NormalizeError = string.Empty;
            t.NormalizeScope.LoadValue(scope);
            t.NormalizeType.LoadValue(type);
            return;
        }
        t.NormalizeError = "Couldn't read URL normalization: " + (r.Success ? "unexpected answer" : r.Error);
        t.NormalizeScope.MarkUnavailable();
        t.NormalizeType.MarkUnavailable();
    }

    /// <summary>The transforms in one of the answer's lists. Ids come from the network: anything that isn't a plain
    /// lower-case id is skipped, and a list longer than any zone has is cut.</summary>
    internal static List<CfManagedHeader> ParseManagedHeaders(JsonNode? list)
    {
        var items = new List<CfManagedHeader>();
        if (list is not JsonArray arr) return items;
        foreach (var n in arr)
        {
            if (n is not JsonObject o || CfJson.StrOrNull(o["id"]) is not { } id || !IsWord(id)) continue;
            var conflicts = o["conflicts_with"] is JsonArray c
                ? c.Select(x => CfJson.StrOrNull(x)).OfType<string>().Where(IsWord).Take(20).ToList()
                : new List<string>();
            items.Add(new CfManagedHeader(id, CfJson.Bool(o["enabled"]), CfJson.Bool(o["has_conflict"]), conflicts));
            if (items.Count == 50) break;
        }
        return items;
    }

    // a Managed Transform id or a normalization value: "remove_x-powered-by_header", "rfc3986"
    private static bool IsWord(string s)
        => s.Length is > 0 and <= 80 && s.All(c => c is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '_' or '-');

    /// <summary>A transform's title and description; one this app doesn't know gets a title made from its id.</summary>
    internal static (string Title, string Description) ManagedHeaderText(string id) => id switch
    {
        "add_visitor_location_headers" => ("Add visitor location headers",
            "Send your origin the visitor's city, region, country and time zone (cf-ipcity…)."),
        "remove_visitor_ip_headers" => ("Remove visitor IP headers",
            "Strip the headers that carry the visitor's IP before requests reach your origin."),
        "add_client_certificate_headers" => ("Add TLS client auth headers",
            "Tell your origin about the visitor's client certificate (mTLS)."),
        "add_waf_credential_check_status_header" => ("Add leaked credentials checks header",
            "Tell your origin when a login used leaked credentials (Exposed-Credential-Check)."),
        "add_true_client_ip_headers" => ("Add True-Client-IP header",
            "Send your origin the visitor's IP in a True-Client-IP header."),
        "add_bot_protection_headers" => ("Add bot protection headers",
            "Send your origin Cloudflare's bot score and related details."),
        "remove_x-powered-by_header" => ("Remove \"X-Powered-By\" headers",
            "Hide which software your origin runs from visitors."),
        "add_security_headers" => ("Add security headers",
            "Add X-Content-Type-Options, X-Frame-Options and Referrer-Policy to responses."),
        _ => (TitleFromId(id), "A newer Managed Transform."),
    };

    private static string TitleFromId(string id)
    {
        var words = id.Split('_', StringSplitOptions.RemoveEmptyEntries)
                      .Select(w => w is "ip" or "waf" or "tls" or "url" or "cf" ? w.ToUpperInvariant() : w).ToList();
        if (words.Count == 0) return id;
        words[0] = char.ToUpperInvariant(words[0][0]) + words[0][1..];
        return string.Join(' ', words);
    }

    // "turn … off first" while it conflicts with one that is on
    private static void SetConflict(CfTransforms t, CfManagedHeader h)
    {
        if (h.HasConflict && !h.Enabled)
        {
            var names = h.ConflictsWith.Select(c => "“" + ManagedHeaderText(c).Title + "”").ToList();
            t.Conflicts[h.Id] = names.Count > 0
                ? $"Can't be on with {string.Join(" or ", names)}: turn that off first."
                : "Can't be on with another transform that is on.";
        }
        else t.Conflicts.Remove(h.Id);
    }

    // ---------- changing ----------

    /// <summary>The PATCH body that turns one transform on or off (the API leaves the others as they are).</summary>
    internal static JsonObject ManagedHeaderBody(string id, bool enabled, bool response) => new()
    {
        [response ? ResponseHeadersKey : RequestHeadersKey] = new JsonArray(new JsonObject { ["id"] = id, ["enabled"] = enabled }),
    };

    private async Task SetManagedHeaderAsync(CfZone zone, CfTransforms t, CfSetting s, string value, bool response)
    {
        if (IsLocked || s.IsBusy) { s.Revert(); return; }
        var api = Api(out string error);
        if (api is null) { s.Revert(); s.Error = error; return; }
        int session = _sessionGen;
        bool enable = value == s.OnValue;
        s.IsBusy = true;
        s.Error = string.Empty;
        CfResponse r;
        try
        {
            r = await api.PatchAsync(CloudflareApi.ZonePath(zone.Id) + "/managed_headers", ManagedHeaderBody(s.Id, enable, response),
                                     CfPermission.ZoneWaf, _sessionCts.Token);
        }
        catch (OperationCanceledException) { s.IsBusy = false; s.Revert(); return; }
        s.IsBusy = false;
        if (session != _sessionGen) return;
        bool current = SelectedZone?.Id == zone.Id;
        if (!r.Success)
        {
            s.Revert();
            s.Error = PlanText(r, CfPlan.Free);
            if (current) SetError($"{s.Title} wasn't changed: {s.Error}");
            return;
        }

        // The answer's states (turning one on can block another): every row it names, then this one if it didn't.
        bool named = false;
        if (r.Result is JsonObject o)
        {
            foreach (var (key, rows) in new[] { (RequestHeadersKey, t.RequestRows), (ResponseHeadersKey, t.ResponseRows) })
                foreach (var h in ParseManagedHeaders(o[key]))
                {
                    if (rows.FirstOrDefault(x => x.Id == h.Id) is not { } row || (row.IsBusy && !ReferenceEquals(row, s))) continue;
                    SetConflict(t, h);
                    row.SetValue(h.Enabled ? "true" : "false");
                    named |= ReferenceEquals(row, s);
                }
        }
        if (!named)
        {
            t.Conflicts.Remove(s.Id);
            s.SetValue(enable ? "true" : "false");
        }
        if (current) SetStatus($"{s.Title}: {(s.IsOn ? "on" : "off")} for {zone.Name}.");
    }

    /// <summary>The PUT body for URL normalization: both fields, one of them changed.</summary>
    internal static JsonObject NormalizationBody(string scope, string type) => new() { ["scope"] = scope, ["type"] = type };

    private async Task SetUrlNormalizationAsync(CfZone zone, CfTransforms t, CfSetting s, string value)
    {
        var scope = t.NormalizeScope;
        var type = t.NormalizeType;
        // the PUT carries both: neither may be mid-change, and both must be known
        if (IsLocked || scope.IsBusy || type.IsBusy || !scope.IsAvailable || !type.IsAvailable) { s.Revert(); return; }
        var api = Api(out string error);
        if (api is null) { s.Revert(); s.Error = error; return; }
        int session = _sessionGen;
        bool isScope = ReferenceEquals(s, scope);
        var body = NormalizationBody(isScope ? value : scope.Value, isScope ? type.Value : value);
        s.IsBusy = true;
        s.Error = string.Empty;
        CfResponse r;
        try
        {
            r = await api.PutAsync(CloudflareApi.ZonePath(zone.Id) + "/url_normalization", body, CfPermission.ZoneWaf, _sessionCts.Token);
        }
        catch (OperationCanceledException) { s.IsBusy = false; s.Revert(); return; }
        s.IsBusy = false;
        if (session != _sessionGen) return;
        bool current = SelectedZone?.Id == zone.Id;
        if (!r.Success)
        {
            s.Revert();
            s.Error = PlanText(r, CfPlan.Free);
            if (current) SetError($"{s.Title} wasn't changed: {s.Error}");
            return;
        }
        string? nowScope = CfJson.StrOrNull(r.Result?["scope"]), nowType = CfJson.StrOrNull(r.Result?["type"]);
        scope.SetValue(nowScope is { } sc && IsWord(sc) ? sc : body["scope"]!.GetValue<string>());
        type.SetValue(nowType is { } ty && IsWord(ty) ? ty : body["type"]!.GetValue<string>());
        if (current) SetStatus($"{s.Title}: {Label(s)} for {zone.Name}.");
    }
}
