using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using Echoes.Helpers;
using Echoes.Tests.Support;
using Echoes.ViewModels;

namespace Echoes.Tests;

/// <summary>
/// The DigitalOcean client against a stand-in API on this computer's loopback address: refusals (401, a 403 that names
/// the scope it needs), pagination, the rate limit, action polling, the checks on ids and names that go into a URL, that
/// the token never shows in an error, and how droplets, records and domains are read from an answer.
/// </summary>
[Collection(HetznerCollection.Name)]
public sealed class DigitalOceanApiTests : IDisposable
{
    private static CancellationToken Test => TestContext.Current.CancellationToken;

    // a stand-in token, longer than an error id is shown: no test ever uses a real one
    private const string Token = "doTestToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUV";
    private const string FirewallId = "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0";

    private readonly string _savedRoot = DigitalOceanApi.BaseUrl;
    private readonly TimeSpan _savedPoll = DigitalOceanApi.PollInterval;

    public DigitalOceanApiTests() => DigitalOceanApi.PollInterval = TimeSpan.FromMilliseconds(10);

    public void Dispose()
    {
        DigitalOceanApi.BaseUrl = _savedRoot;
        DigitalOceanApi.PollInterval = _savedPoll;
    }

    private static DigitalOceanApi Client(MockHttp mock)
    {
        DigitalOceanApi.BaseUrl = mock.Root + "/v2";
        return DigitalOceanApi.Create(Token, null, null, null);
    }

    // DigitalOcean's error answer: {"id": "forbidden", "message": "…"}
    private static string Error(string id, string message) => new JsonObject { ["id"] = id, ["message"] = message }.ToJsonString();

    private static Dictionary<string, string> Headers(string name, string value) => new() { [name] = value };

    // ---------------------------------------------------------------- requests and refusals

    [Fact]
    public async Task The_token_goes_in_the_authorization_header_only()
    {
        using var mock = new MockHttp(_ => MockHttp.Response.Json("{\"account\":{\"status\":\"active\"}}"));
        using var api = Client(mock);
        var r = await api.GetAsync("/account", Test);
        Assert.True(r.Success, r.Error);
        var req = Assert.Single(mock.Requests);
        Assert.Equal("Bearer " + Token, req.Authorization);
        Assert.Equal("/v2/account", req.Path);
        Assert.DoesNotContain(Token, req.Path, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_change_sends_its_body_and_a_delete_takes_an_empty_answer()
    {
        using var mock = new MockHttp(req => req.Method == "DELETE"
            ? new MockHttp.Response(204)
            : MockHttp.Response.Json("{\"action\":{\"id\":1,\"type\":\"power_on\",\"status\":\"in-progress\"}}", 201));
        using var api = Client(mock);

        var r = await api.PostAsync(DigitalOceanApi.DropletPath(42) + "/actions", new JsonObject { ["type"] = "power_on" }, Test);
        Assert.True(r.Success, r.Error);
        Assert.Equal(201, r.Status);
        Assert.Equal(1L, DoAction.From(r.Body?["action"])?.Id);
        Assert.Equal("{\"type\":\"power_on\"}", mock.Requests[0].Body);

        // no body given: an empty object goes out
        await api.PostAsync("/droplets/42/actions", null, Test);
        Assert.Equal("{}", mock.Requests[1].Body);

        var d = await api.DeleteAsync(DigitalOceanApi.RecordPath("example.com", 12), Test);
        Assert.True(d.Success, d.Error);
        Assert.Equal(204, d.Status);
        Assert.Null(d.Body);
        Assert.Equal("/v2/domains/example.com/records/12", mock.Requests[2].Path);
    }

    [Fact]
    public async Task A_refused_token_is_reported_as_such_without_the_token()
    {
        // an answer that repeats the token must not bring it into the error text
        using var mock = new MockHttp(_ => MockHttp.Response.Json(Error("unauthorized", "Unable to authenticate you with " + Token), 401));
        using var api = Client(mock);
        var r = await api.GetAsync("/account", Test);
        Assert.False(r.Success);
        Assert.True(r.AuthFailed);
        Assert.False(r.Forbidden);
        Assert.False(r.ReadOnly);
        Assert.Equal(401, r.Status);
        Assert.Equal("unauthorized", r.Code);
        Assert.Contains("doesn't accept this token", r.Error, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, r.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_refused_change_names_the_scope_it_needs()
    {
        using var mock = new MockHttp(_ => MockHttp.Response.Json(Error("forbidden", "You do not have access for the attempted action."), 403));
        using var api = Client(mock);
        var r = await api.PostAsync("/droplets/42/actions", new JsonObject { ["type"] = "reboot" }, Test);
        Assert.False(r.Success);
        Assert.True(r.Forbidden);
        Assert.True(r.ReadOnly);
        Assert.False(r.AuthFailed);
        Assert.Equal("droplet:update", r.Scope);
        Assert.StartsWith("You do not have access for the attempted action. (forbidden) — ", r.Error, StringComparison.Ordinal);
        Assert.Contains("it needs the droplet:update scope", r.Error, StringComparison.Ordinal);
        Assert.Contains("A Read Only token can't change anything.", r.Error, StringComparison.Ordinal);
        Assert.Contains("API → Tokens", r.Error, StringComparison.Ordinal);
        Assert.EndsWith("Custom Scopes that include droplet:update.", r.Error, StringComparison.Ordinal);

        // a firewall change also needs read access to what the firewall applies to
        var fw = await api.PutAsync(DigitalOceanApi.FirewallPath(FirewallId), new JsonObject { ["name"] = "web" }, Test);
        Assert.Equal("firewall:update", fw.Scope);
        Assert.Contains("read access to everything the firewall applies to", fw.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_refused_read_is_not_taken_for_a_read_only_token()
    {
        using var mock = new MockHttp(_ => MockHttp.Response.Json(Error("forbidden", "You do not have access for the attempted action."), 403));
        using var api = Client(mock);
        var r = await api.GetAllAsync("/domains", "domains", Test);
        Assert.False(r.Success);
        Assert.True(r.Forbidden);
        Assert.False(r.ReadOnly);
        Assert.Equal(403, r.Status);
        Assert.Equal("domain:read", r.Scope);
        Assert.Contains("isn't allowed to read this: it needs the domain:read scope", r.Error, StringComparison.Ordinal);
        Assert.DoesNotContain("Read Only", r.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_403_page_that_isnt_digitaloceans_is_no_scope_refusal()
    {
        using var mock = new MockHttp(_ => new MockHttp.Response(403, "<html><body>Access denied by a filter</body></html>"));
        using var api = Client(mock);
        var r = await api.GetAllAsync("/droplets", "droplets", Test);
        Assert.False(r.Success);
        Assert.False(r.Forbidden);
        Assert.False(r.ReadOnly);
        Assert.Equal("", r.Scope);
        Assert.Equal(403, r.Status);
        Assert.DoesNotContain("scope", r.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Other_errors_bring_digitaloceans_message()
    {
        using var mock = new MockHttp(req => req.Path switch
        {
            "/v2/domains" => MockHttp.Response.Json(Error("unprocessable_entity", "Name can't be blank"), 422),
            "/v2/droplets/7" => MockHttp.Response.Json(Error("not_found", "The resource you were accessing could not be found."), 404),
            _ => new MockHttp.Response(500, "<html><body>Internal Server Error</body></html>"),
        });
        using var api = Client(mock);
        var bad = await api.PostAsync("/domains", new JsonObject { ["name"] = "" }, Test);
        Assert.Equal("Name can't be blank (unprocessable_entity)", bad.Error);
        var gone = await api.GetAsync(DigitalOceanApi.DropletPath(7), Test);
        Assert.True(gone.NotFound);
        Assert.Equal("not_found", gone.Code);
        var down = await api.GetAsync("/account", Test);
        Assert.Equal(500, down.Status);
        Assert.Equal("request failed (HTTP 500)", down.Error);
    }

    [Theory]
    [InlineData("[{\"id\":1}]")]               // not an object
    [InlineData("{\"droplets\":[{\"id\":1}")]   // cut short
    public async Task A_success_whose_answer_cant_be_read_is_an_error(string body)
    {
        using var mock = new MockHttp(_ => MockHttp.Response.Json(body));
        using var api = Client(mock);
        var r = await api.GetAsync("/droplets", Test);
        Assert.False(r.Success);
        Assert.Equal(200, r.Status);
        Assert.Equal("DigitalOcean's answer couldn't be read (HTTP 200).", r.Error);
    }

    [Theory]
    [InlineData("")]
    [InlineData("droplets")]
    [InlineData("/domains/../account")]
    [InlineData("/domains//records")]
    [InlineData("/droplets#fragment")]
    [InlineData("/droplets\\42")]
    public async Task A_path_that_isnt_a_plain_api_path_is_never_sent(string path)
    {
        using var mock = new MockHttp(_ => MockHttp.Response.Json("{}"));
        using var api = Client(mock);
        var r = await api.GetAsync(path, Test);
        Assert.False(r.Success);
        Assert.Equal("Invalid request.", r.Error);
        Assert.Empty(mock.Requests);
    }

    // ---------------------------------------------------------------- lists, the rate limit, actions

    [Fact]
    public async Task A_list_is_read_across_its_pages_without_following_their_links()
    {
        using var mock = new MockHttp(req => req.Path.EndsWith("&page=1", StringComparison.Ordinal)
            ? MockHttp.Response.Json("{\"droplets\":[{\"id\":1},{\"id\":2}],\"links\":{\"pages\":{\"last\":\"https://elsewhere.example.com/v2/droplets?page=2&per_page=200\","
                                     + "\"next\":\"https://elsewhere.example.com/v2/droplets?page=2&per_page=200\"}},\"meta\":{\"total\":3}}")
            : MockHttp.Response.Json("{\"droplets\":[{\"id\":3}],\"links\":{\"pages\":{\"first\":\"https://elsewhere.example.com/v2/droplets?page=1&per_page=200\","
                                     + "\"prev\":\"https://elsewhere.example.com/v2/droplets?page=1&per_page=200\"}},\"meta\":{\"total\":3}}"));
        using var api = Client(mock);
        var r = await api.GetAllAsync("/droplets", "droplets", Test);
        Assert.True(r.Success, r.Error);
        Assert.False(r.Truncated);
        Assert.Equal(new long?[] { 1, 2, 3 }, r.Items.Select(i => CfJson.Long(i["id"])).ToArray());
        Assert.Equal(new[] { "/v2/droplets?per_page=200&page=1", "/v2/droplets?per_page=200&page=2" }, mock.Requests.Select(q => q.Path).ToArray());
    }

    [Fact]
    public async Task A_list_stops_at_the_page_cap_and_says_so()
    {
        // every page claims there is another one
        using var mock = new MockHttp(_ => MockHttp.Response.Json("{\"domains\":[{\"name\":\"example.com\"}],\"links\":{\"pages\":{\"next\":\"https://api.digitalocean.com/v2/domains?page=99\"}}}"));
        using var api = Client(mock);
        var r = await api.GetAllAsync("/domains", "domains", Test, maxPages: 3);
        Assert.True(r.Success, r.Error);
        Assert.True(r.Truncated);
        Assert.Equal(3, mock.Requests.Count);
        Assert.Equal(3, r.Items.Count);
    }

    [Fact]
    public async Task An_empty_page_ends_the_list_whatever_its_links_say()
    {
        using var mock = new MockHttp(_ => MockHttp.Response.Json("{\"droplets\":[],\"links\":{\"pages\":{\"next\":\"https://api.digitalocean.com/v2/droplets?page=2\"}}}"));
        using var api = Client(mock);
        var r = await api.GetAllAsync("/droplets", "droplets", Test);
        Assert.True(r.Success, r.Error);
        Assert.False(r.Truncated);
        Assert.Empty(r.Items);
        Assert.Single(mock.Requests);
    }

    [Fact]
    public async Task A_rate_limited_request_is_retried_after_a_short_wait()
    {
        int calls = 0;
        using var mock = new MockHttp(_ => Interlocked.Increment(ref calls) == 1
            ? new MockHttp.Response(429, Error("too_many_requests", "API Rate limit exceeded."), Headers("Retry-After", "0"))
            : MockHttp.Response.Json("{\"account\":{\"status\":\"active\"}}"));
        using var api = Client(mock);
        var r = await api.GetAsync("/account", Test);
        Assert.True(r.Success, r.Error);
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task The_rate_limit_reset_time_is_used_when_there_is_no_retry_after()
    {
        int calls = 0;
        using var mock = new MockHttp(_ => Interlocked.Increment(ref calls) == 1
            ? new MockHttp.Response(429, Error("too_many_requests", "API Rate limit exceeded."),
                                    new Dictionary<string, string> { ["ratelimit-limit"] = "5000", ["ratelimit-remaining"] = "0",
                                                                     ["ratelimit-reset"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture) })
            : MockHttp.Response.Json("{\"account\":{\"status\":\"active\"}}"));
        using var api = Client(mock);
        var r = await api.GetAsync("/account", Test);
        Assert.True(r.Success, r.Error);
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task A_rate_limit_that_lasts_is_reported_after_a_few_tries()
    {
        using var mock = new MockHttp(_ => new MockHttp.Response(429, Error("too_many_requests", "API Rate limit exceeded."), Headers("Retry-After", "0")));
        using var api = Client(mock);
        var r = await api.GetAsync("/account", Test);
        Assert.False(r.Success);
        Assert.Equal(429, r.Status);
        Assert.Equal(3, mock.Requests.Count);
        Assert.Contains("5,000 requests an hour", r.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_long_rate_limit_wait_is_reported_at_once()
    {
        string inAnHour = DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        using var mock = new MockHttp(_ => new MockHttp.Response(429, Error("too_many_requests", "API Rate limit exceeded."), Headers("ratelimit-reset", inAnHour)));
        using var api = Client(mock);
        var r = await api.GetAsync("/account", Test);
        Assert.Equal(429, r.Status);
        Assert.Single(mock.Requests);
        Assert.Contains("Try again in a minute", r.Error, StringComparison.Ordinal);
    }

    [Fact]
    public void The_wait_before_a_retry_is_never_negative_or_long()
    {
        using var none = new HttpResponseMessage((HttpStatusCode)429);
        Assert.Equal(TimeSpan.FromSeconds(2), DigitalOceanApi.RetryWait(none));

        using var garbled = new HttpResponseMessage((HttpStatusCode)429);
        garbled.Headers.TryAddWithoutValidation("ratelimit-reset", "soon");
        Assert.Equal(TimeSpan.FromSeconds(2), DigitalOceanApi.RetryWait(garbled));

        using var past = new HttpResponseMessage((HttpStatusCode)429);
        past.Headers.TryAddWithoutValidation("ratelimit-reset", DateTimeOffset.UtcNow.AddMinutes(-5).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture));
        Assert.Equal(TimeSpan.Zero, DigitalOceanApi.RetryWait(past));

        using var shortWait = new HttpResponseMessage((HttpStatusCode)429);
        shortWait.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(5));
        Assert.Equal(TimeSpan.FromSeconds(5), DigitalOceanApi.RetryWait(shortWait));

        using var longWait = new HttpResponseMessage((HttpStatusCode)429);
        longWait.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromMinutes(2));
        Assert.Null(DigitalOceanApi.RetryWait(longWait));
    }

    [Fact]
    public async Task A_running_action_is_followed_until_it_completes()
    {
        int polls = 0;
        using var mock = new MockHttp(_ =>
        {
            string status = Interlocked.Increment(ref polls) < 3 ? "in-progress" : "completed";
            return MockHttp.Response.Json($"{{\"action\":{{\"id\":77,\"type\":\"reboot\",\"status\":\"{status}\",\"resource_id\":42,\"resource_type\":\"droplet\"}}}}");
        });
        using var api = Client(mock);
        var start = DoAction.From(JsonNode.Parse("{\"id\":77,\"type\":\"reboot\",\"status\":\"in-progress\"}"));
        Assert.NotNull(start);
        var seen = new List<string>();
        var done = await api.WaitActionAsync(42, start, a => seen.Add(a.Status), Test);
        Assert.True(done.Ok, done.Error);
        Assert.False(done.StillRunning);
        Assert.Equal(3, polls);
        Assert.All(mock.Requests, q => Assert.Equal("/v2/droplets/42/actions/77", q.Path));
        Assert.Equal(new[] { "in-progress", "in-progress", "in-progress", "completed" }, seen);
    }

    [Fact]
    public async Task An_action_that_errored_is_reported()
    {
        using var mock = new MockHttp(_ => MockHttp.Response.Json("{\"action\":{\"id\":9,\"type\":\"power_off\",\"status\":\"errored\"}}"));
        using var api = Client(mock);
        var done = await api.WaitActionAsync(42, new DoAction { Id = 9, Type = "power_off", Status = "in-progress" }, null, Test);
        Assert.False(done.Ok);
        Assert.False(done.StillRunning);
        Assert.Equal("DigitalOcean reports that the action failed (power_off).", done.Error);
        Assert.Equal("/v2/droplets/42/actions/9", Assert.Single(mock.Requests).Path);
    }

    [Fact]
    public async Task A_wait_that_gives_up_doesnt_call_the_action_failed()
    {
        // the polls aren't answered: after three tries the action is taken as still running
        using var mock = new MockHttp(_ => new MockHttp.Response(500, "<html>busy</html>"));
        using var api = Client(mock);
        var running = new DoAction { Id = 5, Type = "shutdown", Status = "in-progress" };
        var lost = await api.WaitActionAsync(42, running, null, Test);
        Assert.False(lost.Ok);
        Assert.True(lost.StillRunning);
        Assert.Equal(3, mock.Requests.Count);

        // out of time before the first poll
        var late = await api.WaitActionAsync(42, running, null, Test, TimeSpan.Zero);
        Assert.True(late.StillRunning);
        Assert.Contains("still running", late.Error, StringComparison.Ordinal);
        Assert.Equal(3, mock.Requests.Count);

        // an action that is already over isn't polled
        var finished = await api.WaitActionAsync(42, new DoAction { Id = 5, Type = "shutdown", Status = "completed" }, null, Test);
        Assert.True(finished.Ok);
        Assert.Equal(3, mock.Requests.Count);
    }

    [Fact]
    public void An_action_is_read_only_from_an_action_object()
    {
        Assert.Null(DoAction.From(JsonNode.Parse("{\"id\":0,\"status\":\"completed\"}")));
        Assert.Null(DoAction.From(JsonNode.Parse("{\"id\":\"7\",\"status\":\"completed\"}")));
        Assert.Null(DoAction.From(JsonNode.Parse("[1]")));
        Assert.Null(DoAction.From(null));
        Assert.True(DoAction.From(JsonNode.Parse("{\"id\":7,\"status\":\"completed\"}"))?.IsSuccess);
        Assert.True(DoAction.From(JsonNode.Parse("{\"id\":7,\"status\":\"errored\"}"))?.IsError);
        // a status this build doesn't know is waited on, not taken for an end
        Assert.True(DoAction.From(JsonNode.Parse("{\"id\":7,\"status\":\"paused\"}"))?.IsRunning);
    }

    [Fact]
    public async Task A_redirect_is_not_followed()
    {
        int elsewhere = 0;
        using var other = new MockHttp(_ => { Interlocked.Increment(ref elsewhere); return MockHttp.Response.Json("{}"); });
        using var mock = new MockHttp(_ => new MockHttp.Response(302, "", Headers("Location", other.Root + "/v2/account")));
        using var api = Client(mock);
        var r = await api.GetAsync("/account", Test);
        Assert.False(r.Success);
        Assert.Equal(302, r.Status);
        Assert.Equal(0, elsewhere);
    }

    // ---------------------------------------------------------------- secrets and what goes into a URL

    [Fact]
    public async Task No_error_path_shows_the_token()
    {
        // nothing listens on this port: a connection error
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        DigitalOceanApi.BaseUrl = $"http://127.0.0.1:{port}/v2";
        using (var api = DigitalOceanApi.Create(Token, null, null, null))
        {
            var r = await api.GetAsync("/account", Test);
            Assert.False(r.Success);
            Assert.DoesNotContain(Token, r.Error, StringComparison.Ordinal);
        }

        // an answer that isn't JSON, a long message that ends with the token, and an error id that is the token
        using var mock = new MockHttp(req => req.Path switch
        {
            "/v2/html" => new MockHttp.Response(502, "<html>" + Token + "</html>"),
            "/v2/long" => MockHttp.Response.Json(Error("unprocessable_entity", new string('x', 290) + Token), 422),
            _ => MockHttp.Response.Json(Error(Token, "bad " + Token), 422),
        });
        using var api2 = Client(mock);
        foreach (var path in new[] { "/html", "/long", "/domains" })
        {
            var r = await api2.GetAsync(path, Test);
            Assert.False(r.Success);
            // not even its start: a secret is taken out before a text is clipped
            Assert.DoesNotContain(Token[..8], r.Error, StringComparison.Ordinal);
            Assert.DoesNotContain(Token[..8], r.Code, StringComparison.Ordinal);
        }

        // a token that can't be one: the message doesn't repeat it either
        var ex = Assert.Throws<ArgumentException>(() => DigitalOceanApi.Create("abc def" + Token, null, null, null));
        Assert.DoesNotContain(Token, ex.Message, StringComparison.Ordinal);
        // nor does the proxy password, or a proxy address with a password in it
        using var withProxy = DigitalOceanApi.Create(Token, "http://user:pr0xyPassw0rd@127.0.0.1:" + port, "user", "pr0xyPassw0rd");
        var rp = await withProxy.GetAsync("/account", Test);
        Assert.False(rp.Success);
        Assert.DoesNotContain("pr0xyPassw0rd", rp.Error, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, rp.Error, StringComparison.Ordinal);
    }

    [Fact]
    public void The_api_root_can_only_be_the_real_one_or_loopback()
    {
        Assert.Throws<ArgumentException>(() => DigitalOceanApi.BaseUrl = "https://api.digitalocean.com.example.net/v2");
        Assert.Throws<ArgumentException>(() => DigitalOceanApi.BaseUrl = "http://192.0.2.1/v2");
        Assert.Throws<ArgumentException>(() => DigitalOceanApi.BaseUrl = "http://user:pw@127.0.0.1:9/v2");
        Assert.Throws<ArgumentException>(() => DigitalOceanApi.BaseUrl = "ftp://127.0.0.1/v2");
        Assert.Throws<ArgumentException>(() => DigitalOceanApi.BaseUrl = "");
        DigitalOceanApi.BaseUrl = "http://127.0.0.1:9/v2/";
        Assert.Equal("http://127.0.0.1:9/v2", DigitalOceanApi.BaseUrl);
        DigitalOceanApi.BaseUrl = DigitalOceanApi.DefaultBaseUrl;
        Assert.Equal("https://api.digitalocean.com/v2", DigitalOceanApi.BaseUrl);
    }

    [Theory]
    [InlineData("", "Enter an API token.")]
    [InlineData("   ", "Enter an API token.")]
    [InlineData("abc def", "Paste it again.")]
    [InlineData("abc\ndef", "Paste it again.")]
    [InlineData("tokén", "Paste it again.")]
    public void A_token_that_cant_be_one_is_refused_with_a_reason(string token, string ending)
    {
        var ex = Assert.Throws<ArgumentException>(() => DigitalOceanApi.Create(token, null, null, null));
        Assert.EndsWith(ending, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_token_is_one_run_of_visible_ascii()
    {
        Assert.True(DigitalOceanApi.IsTokenShape(new string('a', 512)));
        Assert.False(DigitalOceanApi.IsTokenShape(new string('a', 513)));
        Assert.False(DigitalOceanApi.IsTokenShape(null));
        Assert.True(DigitalOceanApi.IsTokenShape(Token));
    }

    [Fact]
    public void Paths_hold_only_checked_ids_and_names()
    {
        Assert.Equal("/droplets/42", DigitalOceanApi.DropletPath(42));
        Assert.Equal("/droplets/42/actions/7", DigitalOceanApi.DropletActionPath(42, 7));
        Assert.Equal("/firewalls/" + FirewallId, DigitalOceanApi.FirewallPath(FirewallId));
        Assert.Equal("/domains/example.com", DigitalOceanApi.DomainPath("example.com"));
        Assert.Equal("/domains/example.com/records", DigitalOceanApi.RecordsPath("example.com"));
        Assert.Equal("/domains/example.com/records/12", DigitalOceanApi.RecordPath("example.com", 12));

        Assert.Throws<ArgumentException>(() => DigitalOceanApi.DropletPath(0));
        Assert.Throws<ArgumentException>(() => DigitalOceanApi.DropletPath(9007199254740992));
        Assert.Throws<ArgumentException>(() => DigitalOceanApi.DropletActionPath(42, -1));
        Assert.Throws<ArgumentException>(() => DigitalOceanApi.FirewallPath("../droplets"));
        Assert.Throws<ArgumentException>(() => DigitalOceanApi.FirewallPath(FirewallId[..^1]));
        Assert.Throws<ArgumentException>(() => DigitalOceanApi.FirewallPath(FirewallId.Replace('-', '/')));
        Assert.Throws<ArgumentException>(() => DigitalOceanApi.DomainPath("Example.com"));
        Assert.Throws<ArgumentException>(() => DigitalOceanApi.DomainPath("example.com/records"));
        Assert.Throws<ArgumentException>(() => DigitalOceanApi.DomainPath("../account"));
        Assert.Throws<ArgumentException>(() => DigitalOceanApi.RecordPath("example.com", 0));
    }

    [Theory]
    [InlineData("4242", 4242L)]
    [InlineData("-1", null)]
    [InlineData("+1", null)]
    [InlineData(" 1", null)]
    [InlineData("1e3", null)]
    [InlineData("1.0", null)]
    [InlineData("0", null)]
    [InlineData("9007199254740992", null)]
    [InlineData("", null)]
    public void Ids_are_plain_positive_numbers(string text, long? expected)
        => Assert.Equal(expected, DigitalOceanApi.TryParseId(text, out long id) ? id : (long?)null);

    [Theory]
    [InlineData("GET", "/account", "account:read")]
    [InlineData("GET", "/droplets?per_page=200&page=1", "droplet:read")]
    [InlineData("POST", "/droplets/42/actions", "droplet:update")]
    [InlineData("GET", "/droplets/42/actions/7", "droplet:read")]
    [InlineData("GET", "/firewalls", "firewall:read")]
    [InlineData("PUT", "/firewalls/" + FirewallId, "firewall:update")]
    [InlineData("GET", "/domains/example.com/records", "domain:read")]
    [InlineData("POST", "/domains", "domain:create")]
    [InlineData("POST", "/domains/example.com/records", "domain:create")]
    [InlineData("PATCH", "/domains/example.com/records/12", "domain:update")]
    [InlineData("DELETE", "/domains/example.com/records/12", "domain:delete")]
    [InlineData("GET", "/sizes", "")]
    public void A_refusal_names_the_scope_the_call_needs(string method, string path, string scope)
        => Assert.Equal(scope, DigitalOceanApi.ScopeFor(new HttpMethod(method), path));

    // ---------------------------------------------------------------- what an answer is read into

    [Fact]
    public void A_droplet_is_read_with_its_addresses_size_and_image()
    {
        var d = DoDroplet.From(JsonNode.Parse("""
            {"id":101,"name":"web-1","status":"active","size_slug":"s-1vcpu-1gb","vcpus":1,"memory":1024,"disk":25,
             "region":{"name":"New York 3","slug":"nyc3"},"image":{"distribution":"Ubuntu","name":"24.04 (LTS) x64"},
             "networks":{"v4":[{"ip_address":"10.10.0.5","type":"private"},{"ip_address":"192.0.2.10","type":"public"},
                               {"ip_address":"2001:db8::1","type":"public"},{"ip_address":"not-an-ip","type":"public"}],
                         "v6":[{"ip_address":"192.0.2.11","type":"public"},{"ip_address":"2001:DB8:0:0::10","type":"public"}]},
             "tags":["prod","web"],"features":["monitoring"],"vpc_uuid":"0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
             "created_at":"2020-07-21T12:00:00Z"}
            """));
        Assert.NotNull(d);
        Assert.Equal(101L, d.Id);
        Assert.Equal("web-1", d.Name);
        Assert.Equal("1 vCPU · 1 GB · 25 GB", d.SizeText);
        Assert.Equal("New York 3", d.Region);
        Assert.Equal("nyc3", d.RegionSlug);
        Assert.Equal("Ubuntu 24.04 (LTS) x64", d.Image);
        // only an address of its own family, each once
        Assert.Equal("192.0.2.10", d.Ipv4);
        Assert.Equal(new[] { "192.0.2.10" }, d.PublicIpv4);
        Assert.Equal(new[] { "10.10.0.5" }, d.PrivateIpv4);
        Assert.Equal("2001:db8::10", d.Ipv6);
        Assert.Equal(new[] { "prod", "web" }, d.Tags);
        Assert.Equal("0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", d.VpcUuid);
        Assert.Equal("Running", d.StatusText);
        Assert.False(d.CanPowerOn);
        Assert.True(d.CanPowerOff);
        Assert.Equal(new DateTimeOffset(2020, 7, 21, 12, 0, 0, TimeSpan.Zero).ToLocalTime().ToString("MMM d, yyyy", CultureInfo.InvariantCulture), d.Created);
    }

    [Theory]
    [InlineData(512, "512 MB")]
    [InlineData(1536, "1.5 GB")]
    [InlineData(2048, "2 GB")]
    public void Memory_is_shown_in_mb_below_a_gb_and_in_gb_from_it(int mb, string expected)
        => Assert.Equal(expected, DoDroplet.From(JsonNode.Parse($"{{\"id\":1,\"memory\":{mb}}}"))?.SizeText);

    [Fact]
    public void A_broken_droplet_answer_is_read_as_far_as_it_can_be()
    {
        var d = DoDroplet.From(JsonNode.Parse(
            "{\"id\":5,\"name\":\"\\u001b[31m" + new string('x', 500) + "\",\"status\":\"weird\",\"region\":\"nyc3\",\"image\":7,"
            + "\"networks\":[1,2],\"vcpus\":\"1\",\"memory\":-5,\"vpc_uuid\":\"../x\"}"));
        Assert.NotNull(d);
        Assert.Equal(81, d.Name.Length);
        Assert.DoesNotContain('\u001b', d.Name);
        Assert.Equal("Unknown", d.StatusText);
        Assert.True(d.IsChanging);
        Assert.Equal("", d.Region);
        Assert.Equal("", d.Image);
        Assert.Equal("", d.Ipv4);
        Assert.Equal("", d.Ipv6);
        Assert.Empty(d.PrivateIpv4);
        Assert.Equal("", d.SizeText);
        Assert.Equal("", d.VpcUuid);
        Assert.False(d.HasHost);

        Assert.Null(DoDroplet.From(JsonNode.Parse("{\"id\":0}")));
        Assert.Null(DoDroplet.From(JsonNode.Parse("{\"id\":\"5\"}")));
        Assert.Null(DoDroplet.From(JsonNode.Parse("[]")));

        var archived = DoDroplet.From(JsonNode.Parse("{\"id\":6,\"status\":\"archive\"}"));
        Assert.NotNull(archived);
        Assert.False(archived.CanPowerOn);
        Assert.False(archived.CanPowerOff);

        // off, with only an IPv6 address: that is the one other tools get
        var off = DoDroplet.From(JsonNode.Parse("{\"id\":7,\"status\":\"off\",\"networks\":{\"v4\":[],\"v6\":[{\"ip_address\":\"2001:db8::7\",\"type\":\"public\"}]}}"));
        Assert.NotNull(off);
        Assert.Equal("2001:db8::7", off.HostAddress);
        Assert.True(off.CanPowerOn);
        Assert.False(off.CanPowerOff);
    }

    [Fact]
    public void Records_are_read_with_the_fields_of_their_type()
    {
        var mx = DoRecord.From(JsonNode.Parse("""{"id":11,"type":"mx","name":"@","data":"mail.example.com","priority":10,"port":null,"ttl":1800,"weight":null,"flags":null,"tag":null}"""), "example.com");
        Assert.NotNull(mx);
        Assert.Equal("MX", mx.Type);
        Assert.Equal("example.com", mx.FullName);
        Assert.Equal("10 mail.example.com", mx.DataText);
        Assert.Equal("30 min", mx.TtlText);
        Assert.True(mx.IsEditable);

        var srv = DoRecord.From(JsonNode.Parse("""{"id":12,"type":"SRV","name":"_sip._tcp","data":"sip.example.com","priority":10,"port":5060,"ttl":3600,"weight":5}"""), "example.com");
        Assert.NotNull(srv);
        Assert.Equal("10 5 5060 sip.example.com", srv.DataText);
        Assert.Equal("_sip._tcp.example.com", srv.FullName);

        var caa = DoRecord.From(JsonNode.Parse("""{"id":13,"type":"CAA","name":"@","data":"letsencrypt.org","flags":0,"tag":"issue","ttl":3600}"""), "example.com");
        Assert.NotNull(caa);
        Assert.Equal("0 issue \"letsencrypt.org\"", caa.DataText);
        Assert.True(caa.IsEditable);
        // a tag the editor doesn't offer: a save would change it, so the record is only shown
        Assert.False(DoRecord.From(JsonNode.Parse("""{"id":14,"type":"CAA","name":"@","data":"letsencrypt.org","flags":0,"tag":"issuemail","ttl":3600}"""), "example.com")?.IsEditable);

        var soa = DoRecord.From(JsonNode.Parse("""{"id":15,"type":"SOA","name":"","data":"1800","ttl":1800}"""), "example.com");
        Assert.NotNull(soa);
        Assert.Equal("@", soa.Name);
        Assert.False(soa.IsEditable);
    }

    [Fact]
    public void Odd_records_are_left_out_or_only_shown()
    {
        foreach (var type in new[] { "A B", "a-b", "", "ABCDEFGHIJKLMN" })
            Assert.Null(DoRecord.From(new JsonObject { ["id"] = 1, ["type"] = type, ["data"] = "x" }, "example.com"));
        Assert.Null(DoRecord.From(JsonNode.Parse("""{"id":0,"type":"A","data":"203.0.113.7"}"""), "example.com"));

        var noTtl = DoRecord.From(JsonNode.Parse("""{"id":1,"type":"A","name":"www","data":"203.0.113.7","ttl":0}"""), "example.com");
        Assert.NotNull(noTtl);
        Assert.Null(noTtl.Ttl);
        Assert.Equal("\u2013", noTtl.TtlText);   // an en dash

        // a value of two lines, and a type the editor doesn't write
        Assert.False(DoRecord.From(JsonNode.Parse("""{"id":2,"type":"TXT","name":"t","data":"two\nlines"}"""), "example.com")?.IsEditable);
        var spf = DoRecord.From(JsonNode.Parse("""{"id":3,"type":"SPF","name":"@","data":"v=spf1 -all"}"""), "example.com");
        Assert.NotNull(spf);
        Assert.False(spf.IsEditable);
    }

    [Fact]
    public void A_record_changed_elsewhere_is_noticed()
    {
        const string Json = """{"id":11,"type":"MX","name":"@","data":"mail.example.com.","priority":10,"ttl":1800}""";
        var seen = DoRecord.From(JsonNode.Parse(Json), "example.com");
        var same = DoRecord.From(JsonNode.Parse(Json), "example.com");
        var other = DoRecord.From(JsonNode.Parse(Json.Replace("\"priority\":10", "\"priority\":20", StringComparison.Ordinal)), "example.com");
        Assert.NotNull(seen);
        Assert.NotNull(same);
        Assert.NotNull(other);
        Assert.True(seen.SameAs(same));
        Assert.False(seen.SameAs(other));
    }

    [Fact]
    public void A_domain_is_read_in_its_checked_form()
    {
        var d = DoDomain.From(JsonNode.Parse("""{"name":"Example.COM","ttl":1800}"""));
        Assert.NotNull(d);
        Assert.Equal("example.com", d.Name);
        Assert.Equal("TTL 30 min", d.TtlText);
        Assert.Null(DoDomain.From(JsonNode.Parse("""{"name":"com"}""")));
        Assert.Null(DoDomain.From(JsonNode.Parse("""{"name":"../account"}""")));

        var noTtl = DoDomain.From(JsonNode.Parse("""{"name":"example.com","ttl":0}"""));
        Assert.NotNull(noTtl);
        Assert.Null(noTtl.Ttl);
        Assert.Equal("", noTtl.TtlText);
    }

    [Fact]
    public void The_token_check_says_only_the_accounts_state()
    {
        Assert.Equal("Token works.", DigitalOceanViewModel.CheckedText(JsonNode.Parse("""{"status":"active","email":"someone@example.com"}""")));
        Assert.Equal("Token works, but DigitalOcean has locked this account: Your account is locked.",
                     DigitalOceanViewModel.CheckedText(JsonNode.Parse("""{"status":"locked","status_message":"Your account is locked."}""")));
        Assert.Equal("Token works, but DigitalOcean shows a warning on this account.",
                     DigitalOceanViewModel.CheckedText(JsonNode.Parse("""{"status":"warning"}""")));
        Assert.Equal("Token works.", DigitalOceanViewModel.CheckedText(null));
    }
}
