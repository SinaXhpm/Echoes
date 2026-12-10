using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace Echoes.Helpers;

/// <summary>The outcome of one DigitalOcean API call. Never carries the token.</summary>
public sealed class DoResponse
{
    public bool Success { get; init; }
    /// <summary>HTTP status; 0 when no response arrived (network error, timeout).</summary>
    public int Status { get; init; }
    /// <summary>The answer's JSON (on success; an error answer is read into <see cref="Error"/> instead). Null for a
    /// 204 No Content.</summary>
    public JsonNode? Body { get; init; }
    /// <summary>A readable error ("message (id)" plus a hint), already redacted. Empty on success.</summary>
    public string Error { get; init; } = string.Empty;
    /// <summary>DigitalOcean's error id ("forbidden", "not_found", "unprocessable_entity" …); "" when there is none.</summary>
    public string Code { get; init; } = string.Empty;
    /// <summary>401: DigitalOcean doesn't know this token (mistyped, expired, or deleted in the control panel).</summary>
    public bool AuthFailed { get; init; }
    /// <summary>403 on a change: the token may only read (Read Only), or its custom scopes leave this change out.</summary>
    public bool ReadOnly { get; init; }
    /// <summary>403: the token is valid but lacks the scope this call needs (<see cref="Scope"/>).</summary>
    public bool Forbidden { get; init; }
    /// <summary>The scope the call needs ("droplet:update"); "" when this client doesn't know it.</summary>
    public string Scope { get; init; } = string.Empty;
    public bool NotFound => Status == 404;

    internal static DoResponse Fail(string error, int status = 0) => new() { Error = error, Status = status };
}

/// <summary>A paginated list call: every page's items, or the first failure.</summary>
public sealed class DoListResponse
{
    public bool Success { get; init; }
    public int Status { get; init; }
    public string Error { get; init; } = string.Empty;
    public string Code { get; init; } = string.Empty;
    public bool AuthFailed { get; init; }
    public bool ReadOnly { get; init; }
    public bool Forbidden { get; init; }
    public string Scope { get; init; } = string.Empty;
    public List<JsonNode> Items { get; init; } = new();
    /// <summary>The list was cut at the page cap (it has more items than were read).</summary>
    public bool Truncated { get; init; }
}

/// <summary>One asynchronous DigitalOcean action (a power change of a droplet) as last seen.</summary>
public sealed class DoAction
{
    public long Id { get; init; }
    /// <summary>What it does ("power_on", "shutdown" …).</summary>
    public string Type { get; init; } = string.Empty;
    /// <summary>in-progress, completed or errored. DigitalOcean gives no percentage.</summary>
    public string Status { get; init; } = string.Empty;

    public bool IsRunning => Status == "in-progress";
    public bool IsSuccess => Status == "completed";
    public bool IsError => Status == "errored";

    /// <summary>An action object ({"id", "type", "status" …}); null when it isn't one.</summary>
    public static DoAction? From(JsonNode? n)
    {
        if (n is not JsonObject o || CfJson.Long(o["id"]) is not long id || !DigitalOceanApi.IsId(id)) return null;
        return new DoAction
        {
            Id = id,
            Type = DigitalOceanApi.Clip(CfJson.Str(o["type"]), 60),
            Status = CfJson.Str(o["status"]) switch { "completed" => "completed", "errored" => "errored", _ => "in-progress" },
        };
    }
}

/// <summary>How a waited-for action ended.</summary>
public sealed class DoActionResult
{
    public bool Ok { get; init; }
    /// <summary>It was still running when the wait gave up (it may well finish on DigitalOcean's side).</summary>
    public bool StillRunning { get; init; }
    public string Error { get; init; } = string.Empty;
    public DoAction? Action { get; init; }
}

/// <summary>
/// A small DigitalOcean API client (https://api.digitalocean.com/v2) for one account's personal access token and its
/// optional proxy. Droplets, cloud firewalls and DNS (domains and their records) all go through it.
///
/// <para>Security: the token goes out as the Authorization header only, and nothing here logs or echoes it: every error
/// text that reaches the UI is passed through <see cref="Redact"/>. Redirects are NOT followed (the header would go to
/// whatever host a redirect names). Ids (numbers, firewall UUIDs) and domain names are checked before they go into a URL
/// path, and the host is fixed (<see cref="BaseUrl"/>). Answers are untrusted: the body is capped in size and time, and
/// strings taken from it are clipped by the callers.</para>
///
/// <para>A token is Full Access, Read Only, or limited to custom scopes ("droplet:update", "domain:read" …). A 403
/// can't tell those apart, so its error names the scope the refused call needs (<see cref="ScopeFor"/>).</para>
///
/// <para>JSON is read with <see cref="JsonNode"/> and written with <see cref="JsonObject"/> (no reflection; AOT and
/// trim safe).</para>
/// </summary>
public sealed class DigitalOceanApi : IDisposable
{
    public const string DefaultBaseUrl = "https://api.digitalocean.com/v2";
    private const int MaxResponseBytes = 16 * 1024 * 1024;
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(25);
    // 5,000 requests an hour and 250 a minute per token: a 429 is retried when DigitalOcean's wait is short.
    private const int MaxAttempts = 3;
    private static readonly TimeSpan MaxRetryWait = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan RefillWait = TimeSpan.FromSeconds(2);

    /// <summary>Where a token with other scopes is made, in the control panel's words.</summary>
    public const string TokenPageHint = "In the DigitalOcean control panel open API → Tokens and generate a token with Full Access";

    private static string _baseUrl = DefaultBaseUrl;

    /// <summary>
    /// The API root. Test hook only (a local mock server stands in for the API): it accepts the real API or a LOOPBACK
    /// address, nothing else, so user data can never point the client, and the token it sends, at another host. Not
    /// bound to any UI or setting.
    /// </summary>
    internal static string BaseUrl
    {
        get => _baseUrl;
        set
        {
            string v = (value ?? string.Empty).TrimEnd('/');
            if (v == DefaultBaseUrl || IsLoopbackRoot(v)) _baseUrl = v;
            else throw new ArgumentException("The DigitalOcean API root can only be the real API or a loopback test server.");
        }
    }

    /// <summary>Test hook: the pause between two polls of a running action (tests shorten it).</summary>
    internal static TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(1.5);

    private static bool IsLoopbackRoot(string url)
        => Uri.TryCreate(url, UriKind.Absolute, out var u)
           && (u.Scheme == Uri.UriSchemeHttp || u.Scheme == Uri.UriSchemeHttps)
           && u.IsLoopback && string.IsNullOrEmpty(u.UserInfo) && string.IsNullOrEmpty(u.Query) && string.IsNullOrEmpty(u.Fragment);

    private readonly HttpClient _http;
    private readonly string[] _secrets;

    private DigitalOceanApi(HttpClient http, string[] secrets)
    {
        _http = http;
        _secrets = secrets;
    }

    /// <summary>
    /// Build a client for one account's token. Throws <see cref="ArgumentException"/> with a readable message (never
    /// containing the token) when the token or the proxy address is unusable.
    /// </summary>
    public static DigitalOceanApi Create(string? token, string? proxy, string? proxyUser, string? proxyPass)
    {
        token = token?.Trim() ?? string.Empty;
        if (token.Length == 0) throw new ArgumentException("Enter an API token.");
        if (!IsTokenShape(token)) throw new ArgumentException("The token contains spaces, line breaks or other characters a token doesn't have. Paste it again.");

        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,      // the token must never follow a redirect to another host
            AutomaticDecompression = DecompressionMethods.All,
            ConnectTimeout = TimeSpan.FromSeconds(15),
            UseCookies = false,
        };
        if (!string.IsNullOrWhiteSpace(proxy))
        {
            // Same parsing and scheme inference as every other tool (HttpHelper); the message never echoes the address,
            // which may carry user:password@.
            if (!HttpHelper.TryParseProxy(proxy, out var proxyUri))
            {
                handler.Dispose();
                throw new ArgumentException("Invalid proxy address. Use host:port (e.g. 127.0.0.1:1080).");
            }
            var wp = new WebProxy(proxyUri);
            if (!string.IsNullOrWhiteSpace(proxyUser)) wp.Credentials = new NetworkCredential(proxyUser, proxyPass ?? string.Empty);
            handler.Proxy = wp;
            handler.UseProxy = true;
        }
        // No proxy given: the system proxy applies (SocketsHttpHandler's default), as with HttpHelper, and the API's name
        // goes around a resolver that blocks it (ServiceDns).
        else handler.ConnectCallback = ServiceDns.ConnectAsync;

        var http = new HttpClient(handler) { Timeout = Timeout };
        var ver = typeof(DigitalOceanApi).Assembly.GetName().Version;
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"Echoes/{ver?.Major ?? 0}.{ver?.Minor ?? 0}.{ver?.Build ?? 0}");
        http.DefaultRequestHeaders.TryAddWithoutValidation("Authorization", "Bearer " + token);

        var secrets = new List<string>();
        foreach (var s in new[] { token, proxyPass ?? string.Empty })
            if (s.Length >= 4) secrets.Add(s);
        return new DigitalOceanApi(http, secrets.ToArray());
    }

    /// <summary>A token is one run of visible ASCII (DigitalOcean's are "dop_v1_" and 64 hex digits); anything else
    /// would break or split the header.</summary>
    public static bool IsTokenShape(string? token)
    {
        if (string.IsNullOrEmpty(token) || token.Length > 512) return false;
        foreach (char c in token)
            if (c <= ' ' || c >= 0x7F) return false;
        return true;
    }

    public void Dispose() => _http.Dispose();

    // ---------------------------------------------------------------- ids, names and paths

    /// <summary>Droplet, action and record ids are positive integers (kept within 2^53 - 1).</summary>
    public static bool IsId(long id) => id is >= 1 and <= 9007199254740991;

    public static bool TryParseId(string? text, out long id)
        => long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out id) && IsId(id);

    /// <summary>A firewall id: a UUID as DigitalOcean writes it (8-4-4-4-12 hex digits).</summary>
    public static bool IsUuid(string? s)
    {
        if (s is not { Length: 36 }) return false;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (i is 8 or 13 or 18 or 23) { if (c != '-') return false; }
            else if (!char.IsAsciiHexDigit(c)) return false;
        }
        return true;
    }

    public static string DropletPath(long id) => IsId(id) ? "/droplets/" + Num(id) : throw new ArgumentException("Invalid droplet id.");

    /// <summary>Where a droplet's action is polled (it needs droplet:read, which a token that changes droplets has).</summary>
    public static string DropletActionPath(long dropletId, long actionId)
        => IsId(actionId) ? DropletPath(dropletId) + "/actions/" + Num(actionId) : throw new ArgumentException("Invalid action id.");

    public static string FirewallPath(string? id) => IsUuid(id) ? "/firewalls/" + id : throw new ArgumentException("Invalid firewall id.");

    /// <summary>/domains/{name}: the name must already be in its checked form (<see cref="IsDomainKey"/>).</summary>
    public static string DomainPath(string? name) => IsDomainKey(name) ? "/domains/" + name : throw new ArgumentException("Invalid domain name.");

    public static string RecordsPath(string? domain) => DomainPath(domain) + "/records";

    public static string RecordPath(string? domain, long recordId)
        => IsId(recordId) ? RecordsPath(domain) + "/" + Num(recordId) : throw new ArgumentException("Invalid record id.");

    private static string Num(long id) => id.ToString(CultureInfo.InvariantCulture);

    /// <summary>The record types DigitalOcean's DNS knows, in the order the UI lists them. SOA can't be added, deleted
    /// or edited here (DigitalOcean only lets its TTL change).</summary>
    public static readonly string[] RecordTypes = { "A", "AAAA", "CNAME", "MX", "TXT", "NS", "CAA", "SRV", "SOA" };

    public static bool IsRecordType(string? type) => type is not null && Array.IndexOf(RecordTypes, type) >= 0;

    /// <summary>A domain name: two or more labels, ASCII (punycode for IDNs), lower-case, at most 255 characters. The
    /// same DNS rules as the Hetzner tool's zones.</summary>
    public static string? NormalizeDomain(string? input, out string error) => HetznerApi.NormalizeZoneName(input, out error);

    /// <summary>A domain name in the checked form a path and a dynamic DNS job take ("example.com", never "Example.com.").</summary>
    public static bool IsDomainKey(string? name) => name is not null && NormalizeDomain(name, out _) == name;

    /// <summary>What a user typed for a record name, made into DigitalOcean's relative name ("@" for the domain itself).
    /// The same rules as the Hetzner tool's record names.</summary>
    public static string? NormalizeRecordName(string? input, string domain, out string error) => HetznerApi.NormalizeRrName(input, domain, out error);

    /// <summary>The name with the domain: "@" → "example.com", "www" → "www.example.com".</summary>
    public static string FullName(string name, string domain) => HetznerApi.FullName(name, domain);

    internal static string Clip(string? s, int max) => HetznerApi.Clip(s, max);

    /// <summary>
    /// The token scope a call needs, from DigitalOcean's API reference: what a 403 names. "" for a path this client
    /// doesn't call.
    /// </summary>
    internal static string ScopeFor(HttpMethod method, string path)
    {
        int q = path.IndexOf('?');
        string p = q >= 0 ? path[..q] : path;
        bool read = method == HttpMethod.Get;
        if (p == "/account") return "account:read";
        if (p.StartsWith("/droplets", StringComparison.Ordinal)) return read ? "droplet:read" : "droplet:update";
        if (p.StartsWith("/actions", StringComparison.Ordinal)) return "actions:read";
        if (p.StartsWith("/firewalls", StringComparison.Ordinal)) return read ? "firewall:read" : "firewall:update";
        if (p.StartsWith("/domains", StringComparison.Ordinal))
            return read ? "domain:read"
                : method == HttpMethod.Post ? "domain:create"     // a new domain or record
                : method == HttpMethod.Delete ? "domain:delete"
                : "domain:update";
        return string.Empty;
    }

    // ---------------------------------------------------------------- requests

    public Task<DoResponse> GetAsync(string path, CancellationToken ct = default) => SendAsync(HttpMethod.Get, path, null, ct);
    public Task<DoResponse> PostAsync(string path, JsonNode? body, CancellationToken ct = default) => SendAsync(HttpMethod.Post, path, body ?? new JsonObject(), ct);
    public Task<DoResponse> PutAsync(string path, JsonNode body, CancellationToken ct = default) => SendAsync(HttpMethod.Put, path, body, ct);
    public Task<DoResponse> PatchAsync(string path, JsonNode body, CancellationToken ct = default) => SendAsync(HttpMethod.Patch, path, body, ct);
    public Task<DoResponse> DeleteAsync(string path, CancellationToken ct = default) => SendAsync(HttpMethod.Delete, path, null, ct);

    /// <summary>
    /// One request. Never throws for network / HTTP / API failures (they come back as a failed <see cref="DoResponse"/>
    /// with a readable error); only an <see cref="OperationCanceledException"/> for <paramref name="ct"/> escapes.
    /// </summary>
    public async Task<DoResponse> SendAsync(HttpMethod method, string path, JsonNode? body, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(path) || path[0] != '/' || path.Contains("..", StringComparison.Ordinal) || path.Contains("//", StringComparison.Ordinal)
            || path.Contains('#') || path.Contains('\\'))
            return DoResponse.Fail("Invalid request.");
        string? json = body?.ToJsonString();
        for (int attempt = 1; ; attempt++)
        {
            var (result, retryAfter) = await SendOnceAsync(method, path, json, ct).ConfigureAwait(false);
            if (result.Status != 429 || attempt >= MaxAttempts || retryAfter is not { } wait) return result;
            await Task.Delay(wait, ct).ConfigureAwait(false);
        }
    }

    private async Task<(DoResponse Result, TimeSpan? RetryAfter)> SendOnceAsync(HttpMethod method, string path, string? json, CancellationToken ct)
    {
        // HttpClient.Timeout ends with the response headers (ResponseHeadersRead): this deadline covers the body too, and
        // each chunk that arrives re-arms it (ReadCappedAsync), so a long record list on a slow link still completes.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(Timeout);
        try
        {
            using var req = new HttpRequestMessage(method, BaseUrl + path);
            req.Headers.Accept.ParseAdd("application/json");
            if (json != null) req.Content = new StringContent(json, Encoding.UTF8, "application/json");

            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
            string text = await ReadCappedAsync(resp.Content, deadline).ConfigureAwait(false);
            int status = (int)resp.StatusCode;
            var result = Interpret(status, text, method, path);
            return (result, status == 429 ? RetryWait(resp) : null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (OperationCanceledException) { return (DoResponse.Fail($"DigitalOcean didn't answer within {Timeout.TotalSeconds:0} seconds."), null); }
        catch (HttpRequestException ex) { return (DoResponse.Fail("Couldn't reach DigitalOcean: " + Redact(Innermost(ex))), null); }
        catch (IOException ex) { return (DoResponse.Fail("Connection error: " + Redact(ex.Message)), null); }
        catch (ObjectDisposedException) { return (DoResponse.Fail("The request was cancelled."), null); }
        // a proxy scheme the handler can't use (socks5h://, ftp://) throws this from the send
        catch (NotSupportedException ex) { return (DoResponse.Fail("Couldn't reach DigitalOcean: " + Redact(ex.Message)), null); }
    }

    /// <summary>
    /// How long to wait before retrying a 429: Retry-After (sent when the 250-a-minute burst limit is hit), else the
    /// time to ratelimit-reset (a UNIX time: when the oldest request of the hour stops counting); without either, a
    /// couple of seconds. Null when that is longer than a request should wait: the error then says to try later. Never
    /// negative (Task.Delay(-1 ms) would wait forever).
    /// </summary>
    internal static TimeSpan? RetryWait(HttpResponseMessage resp)
    {
        var ra = resp.Headers.RetryAfter;
        TimeSpan? wait = ra?.Delta ?? (ra?.Date is { } at ? at - DateTimeOffset.UtcNow : null);
        if (wait is null && resp.Headers.TryGetValues("ratelimit-reset", out var values))
            foreach (var v in values)
                if (long.TryParse(v.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out long unix))
                {
                    wait = DateTimeOffset.FromUnixTimeSeconds(Math.Min(unix, 253402300799)) - DateTimeOffset.UtcNow;
                    break;
                }
        if (wait is not { } w) return RefillWait;
        if (w > MaxRetryWait) return null;
        return w < TimeSpan.Zero ? TimeSpan.Zero : w;
    }

    /// <summary>
    /// GET every page of a list endpoint (<c>per_page</c> / <c>page</c>, while the answer names a next page in
    /// <c>links.pages.next</c>) and collect the array named <paramref name="listKey"/> ("droplets", "domain_records" …),
    /// up to <paramref name="maxPages"/>. The next page's URL in the answer is never followed: only its presence counts.
    /// </summary>
    public async Task<DoListResponse> GetAllAsync(string path, string listKey, CancellationToken ct = default, int perPage = 200, int maxPages = 25)
    {
        var items = new List<JsonNode>();
        char join = path.Contains('?') ? '&' : '?';
        int page = 1;
        bool more = false;
        perPage = Math.Clamp(perPage, 1, 200);
        while (true)
        {
            var r = await GetAsync($"{path}{join}per_page={perPage}&page={page}", ct).ConfigureAwait(false);
            if (!r.Success)
                return new DoListResponse
                {
                    Status = r.Status, Error = r.Error, Code = r.Code, AuthFailed = r.AuthFailed, ReadOnly = r.ReadOnly,
                    Forbidden = r.Forbidden, Scope = r.Scope,
                };
            int got = 0;
            if (r.Body?[listKey] is JsonArray arr)
                foreach (var n in arr)
                    if (n != null) { items.Add(n); got++; }
            // an empty page is the end whatever the links claim
            more = got > 0 && (r.Body?["links"] as JsonObject)?["pages"] is JsonObject pages && CfJson.Str(pages["next"]).Length > 0;
            if (!more || page >= maxPages) break;
            page++;
        }
        return new DoListResponse { Success = true, Status = 200, Items = items, Truncated = more };
    }

    /// <summary>
    /// Wait for a droplet's action to end, polling it and reporting each state seen. Gives up after
    /// <paramref name="limit"/> (default 3 minutes) with <see cref="DoActionResult.StillRunning"/>. Only a cancellation
    /// of <paramref name="ct"/> throws.
    /// </summary>
    public async Task<DoActionResult> WaitActionAsync(long dropletId, DoAction action, Action<DoAction>? progress, CancellationToken ct,
                                                      TimeSpan? limit = null)
    {
        var until = DateTimeOffset.UtcNow + (limit ?? TimeSpan.FromMinutes(3));
        var current = action;
        progress?.Invoke(current);
        int failures = 0;
        string path = DropletActionPath(dropletId, action.Id);
        while (current.IsRunning)
        {
            if (DateTimeOffset.UtcNow >= until)
                return new DoActionResult { StillRunning = true, Action = current, Error = "It is still running at DigitalOcean; check again in a moment." };
            await Task.Delay(PollInterval, ct).ConfigureAwait(false);
            var r = await GetAsync(path, ct).ConfigureAwait(false);
            if (!r.Success)
            {
                // a lost poll isn't a failed action: try a few more times before saying so
                if (++failures >= 3) return new DoActionResult { StillRunning = true, Action = current, Error = r.Error };
                continue;
            }
            failures = 0;
            if (DoAction.From(r.Body?["action"]) is { } next && next.Id == current.Id) current = next;
            progress?.Invoke(current);
        }
        if (current.IsSuccess) return new DoActionResult { Ok = true, Action = current };
        // an action that errored carries no reason
        return new DoActionResult { Action = current, Error = "DigitalOcean reports that the action failed" + (current.Type.Length > 0 ? $" ({current.Type})." : ".") };
    }

    // ---------------------------------------------------------------- responses + errors

    private DoResponse Interpret(int status, string text, HttpMethod method, string path)
    {
        JsonNode? root = ParseAnswer(text, out bool unreadable);
        if (status is >= 200 and < 300)
        {
            if (unreadable) return DoResponse.Fail($"DigitalOcean's answer couldn't be read (HTTP {status}).", status);
            return new DoResponse { Success = true, Status = status, Body = root };
        }

        // {"id": "forbidden", "message": "You do not have access for the attempted action.", "request_id": "…"}; redacted
        // before it is clipped, which could cut a secret short of what Redact recognizes
        string code = Clip(Redact(CfJson.Str(root?["id"])), 60);
        string msg = Clip(Redact(CfJson.Str(root?["message"])), 300);
        string first = msg.Length > 0
            ? (code.Length > 0 ? $"{msg} ({code})" : msg)
            : unreadable ? $"DigitalOcean's answer couldn't be read (HTTP {status})"
            : $"request failed (HTTP {status})";

        bool auth = status == 401 || code == "unauthorized";
        // only DigitalOcean's own refusal: a 403 page from something on the way (a block page, a filter) says nothing
        // about the token's scopes, and taking it for one would hide the real cause
        bool forbidden = !auth && status == 403 && code == "forbidden";
        bool readOnly = forbidden && method != HttpMethod.Get;
        string scope = forbidden ? ScopeFor(method, path) : string.Empty;
        string? hint = auth ? "DigitalOcean doesn't accept this token. It may be mistyped, expired, or deleted in the control panel. Paste a new one (Edit)."
            : forbidden ? ScopeHint(readOnly, scope, path)
            : status == 429 ? "The token's rate limit (5,000 requests an hour, 250 a minute) is used up for now. Try again in a minute."
            : null;
        string error = Redact(first);
        return new DoResponse
        {
            Status = status,
            Code = code,
            AuthFailed = auth,
            ReadOnly = readOnly,
            Forbidden = forbidden,
            Scope = scope,
            Error = hint is null ? error : error + " — " + hint,
        };
    }

    // What a 403 means for this token: a read it isn't allowed, or a change (a Read Only token, or custom scopes without
    // this one). A firewall can only be changed with read access to everything it applies to as well.
    private static string ScopeHint(bool change, string scope, string path)
    {
        string what = change ? "This token isn't allowed to make this change" : "This token isn't allowed to read this";
        string needs = scope.Length > 0 ? $": it needs the {scope} scope" : string.Empty;
        if (change && path.StartsWith("/firewalls", StringComparison.Ordinal)) needs += ", and read access to everything the firewall applies to (like droplet:read)";
        string readOnly = change ? " A Read Only token can't change anything." : string.Empty;
        string custom = scope.Length > 0 ? $", or with Custom Scopes that include {scope}." : ".";
        return what + needs + "." + readOnly + " " + TokenPageHint + custom;
    }

    /// <summary>Strip anything secret from a message bound for the UI: this client's token and proxy password, and any
    /// user:password@ in a URL.</summary>
    public string Redact(string? message)
    {
        string m = message ?? string.Empty;
        foreach (var s in _secrets) m = m.Replace(s, "•••", StringComparison.Ordinal);
        return CloudflareApi.RedactUserInfo(m);
    }

    private static string Innermost(Exception ex)
    {
        string msg = ex.Message;
        for (var e = ex.InnerException; e != null; e = e.InnerException)
            if (!string.IsNullOrWhiteSpace(e.Message)) msg = e.Message;
        return msg;
    }

    /// <summary>
    /// The answer as JSON with every part of it already readable (a repeated property name or a lone surrogate escape
    /// throws only when touched, which would escape this client's never-throws contract): the tree is walked once here,
    /// and such an answer is <paramref name="unreadable"/>. Null when the body is empty or not JSON.
    /// </summary>
    private static JsonNode? ParseAnswer(string text, out bool unreadable)
    {
        unreadable = false;
        if (!LooksLikeJson(text)) return null;
        try
        {
            var root = JsonNode.Parse(text, documentOptions: new JsonDocumentOptions { MaxDepth = 64 });
            Materialize(root);
            // DigitalOcean answers with an object; anything else would throw where a reader looks up a key
            if (root is not JsonObject) { unreadable = true; return null; }
            return root;
        }
        catch (JsonException) { unreadable = true; return null; }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            unreadable = true;
            return null;
        }
    }

    private static void Materialize(JsonNode? node)
    {
        switch (node)
        {
            case JsonObject o:
                foreach (var p in o) Materialize(p.Value);
                break;
            case JsonArray a:
                foreach (var item in a) Materialize(item);
                break;
            case JsonValue v when v.GetValueKind() == JsonValueKind.String:
                v.GetValue<string>();
                break;
        }
    }

    private static bool LooksLikeJson(string text)
    {
        foreach (char c in text)
        {
            if (char.IsWhiteSpace(c) || c == '\uFEFF') continue;
            return c is '{' or '[';
        }
        return false;
    }

    // idle: cancelled when no data arrives for Timeout (re-armed per chunk), or with the caller's token.
    private static async Task<string> ReadCappedAsync(HttpContent content, CancellationTokenSource idle)
    {
        await using var s = await content.ReadAsStreamAsync(idle.Token).ConfigureAwait(false);
        using var ms = new MemoryStream();
        byte[] buf = new byte[16 * 1024];
        int n;
        while ((n = await s.ReadAsync(buf, idle.Token).ConfigureAwait(false)) > 0)
        {
            idle.CancelAfter(Timeout);
            if (ms.Length + n > MaxResponseBytes) throw new IOException("The response is too large.");
            ms.Write(buf, 0, n);
        }
        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }
}
