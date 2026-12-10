using System.Text.Json.Nodes;
using Echoes.Helpers;
using Echoes.Tests.Support;

namespace Echoes.Tests;

/// <summary>
/// Dynamic DNS for DigitalOcean records, and the Cloudflare and Hetzner jobs saved before them: stand-ins answer for the
/// public-IP services and the three APIs, and the profile is the test folder's (Support/TestData). A new service over the
/// same profile stands for "Echoes restarted".
/// </summary>
[Collection(HetznerCollection.Name)]
public sealed class DigitalOceanDdnsTests : IDisposable
{
    private static CancellationToken Test => TestContext.Current.CancellationToken;

    private const string Token = "doDdnsTestToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP";
    private const string HzToken = "hzDdnsTestToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJ";
    private const string CfToken = "cfDdnsTestToken0123456789abcdefghijklmn";
    private const string CfZone = "0123456789abcdef0123456789abcdef";
    private const string CfRecord = "fedcba9876543210fedcba9876543210";
    private const string RecordPath = "/do/domains/example.com/records/4242";

    // what the stand-ins hold: this device's "public IP", the DigitalOcean record's type and data, the Cloudflare record's
    private volatile string _publicIp = "93.184.216.34";
    private readonly object _gate = new();
    private string _type = "A";
    private string _data = "198.51.100.1";
    private string _cfContent = "93.184.216.34";
    private readonly MockHttp _mock;
    private readonly string _savedDo = DigitalOceanApi.BaseUrl, _savedHz = HetznerApi.BaseUrl, _savedCf = CloudflareApi.BaseUrl;
    private readonly TimeSpan _savedPoll = HetznerApi.PollInterval;

    public DigitalOceanDdnsTests()
    {
        _mock = new MockHttp(Handle);
        DigitalOceanApi.BaseUrl = _mock.Root + "/do";
        HetznerApi.BaseUrl = _mock.Root + "/hz";
        CloudflareApi.BaseUrl = _mock.Root + "/cf";
        HetznerApi.PollInterval = TimeSpan.FromMilliseconds(10);
        // two operators agree on the address: the detector's cross-check passes
        DdnsIpDetector.SetTestSources(new[] { "one|" + _mock.Root + "/ip/1", "two|" + _mock.Root + "/ip/2" }, null);
        ProfileService.Instance.Remove(DdnsService.SettingKey);
    }

    public void Dispose()
    {
        ProfileService.Instance.Remove(DdnsService.SettingKey);
        DdnsIpDetector.SetTestSources(null, null);
        DigitalOceanApi.BaseUrl = _savedDo;
        HetznerApi.BaseUrl = _savedHz;
        CloudflareApi.BaseUrl = _savedCf;
        HetznerApi.PollInterval = _savedPoll;
        _mock.Dispose();
    }

    private MockHttp.Response Handle(MockHttp.Request req)
    {
        if (req.Path.StartsWith("/ip/", StringComparison.Ordinal)) return new MockHttp.Response(200, _publicIp);
        if (req.Path.StartsWith("/do/", StringComparison.Ordinal))
        {
            if (req.Authorization != "Bearer " + Token)
                return MockHttp.Response.Json("{\"id\":\"unauthorized\",\"message\":\"Unable to authenticate you\"}", 401);
            if (req.Path != RecordPath)
                return MockHttp.Response.Json("{\"id\":\"not_found\",\"message\":\"The resource you requested could not be found.\"}", 404);
            lock (_gate)
            {
                if (req.Method == "PATCH") _data = JsonNode.Parse(req.Body)!["data"]!.GetValue<string>();
                return MockHttp.Response.Json(new JsonObject
                {
                    ["domain_record"] = new JsonObject
                    {
                        ["id"] = 4242, ["type"] = _type, ["name"] = "home", ["data"] = _data, ["priority"] = null, ["port"] = null,
                        ["ttl"] = 60, ["weight"] = null, ["flags"] = null, ["tag"] = null,
                    },
                }.ToJsonString());
            }
        }
        if (req.Path.StartsWith("/hz/", StringComparison.Ordinal))
        {
            if (req.Authorization != "Bearer " + HzToken)
                return MockHttp.Response.Json("{\"error\":{\"code\":\"unauthorized\",\"message\":\"unable to authenticate\"}}", 401);
            if (req.Method == "GET" && req.Path == "/hz/zones/7/rrsets/home/A")
                return MockHttp.Response.Json(new JsonObject
                {
                    ["rrset"] = new JsonObject
                    {
                        ["id"] = "home/A", ["name"] = "home", ["type"] = "A", ["ttl"] = 60,
                        ["records"] = new JsonArray { (JsonNode)new JsonObject { ["value"] = _publicIp, ["comment"] = "" } },
                        ["protection"] = new JsonObject { ["change"] = false }, ["zone"] = 7,
                    },
                }.ToJsonString());
            return MockHttp.Response.Json("{\"error\":{\"code\":\"not_found\",\"message\":\"not found\"}}", 404);
        }
        if (req.Path == $"/cf/zones/{CfZone}/dns_records/{CfRecord}")
        {
            if (req.Method == "PATCH")
            {
                _cfContent = JsonNode.Parse(req.Body)!["content"]!.GetValue<string>();
                return MockHttp.Response.Json("{\"success\":true,\"errors\":[],\"result\":{\"type\":\"A\",\"content\":\"" + _cfContent + "\"}}");
            }
            return MockHttp.Response.Json("{\"success\":true,\"errors\":[],\"result\":{\"id\":\"" + CfRecord + "\",\"type\":\"A\",\"content\":\"" + _cfContent + "\"}}");
        }
        return new MockHttp.Response(404, "{}");
    }

    private static DdnsService.Credentials DigitalOcean() => DdnsService.Credentials.ForDigitalOcean(Token, null, null, null);

    private static DdnsJobInfo Job(DdnsService svc, DdnsProvider provider) => svc.Jobs.Single(j => j.Provider == provider);

    private int Patches => _mock.Count("PATCH", RecordPath);
    private int Reads => _mock.Count("GET", RecordPath);

    [Fact]
    public async Task A_record_is_changed_only_when_the_public_ip_differs()
    {
        var svc = new DdnsService();
        Assert.Null(svc.Add(DigitalOcean(), "Personal", "example.com", "example.com", "4242", "home.example.com", "A", "198.51.100.1"));

        // the record holds another address: one PATCH with the new one (and its type, nothing else)
        await svc.RunDueAsync(Test, force: true);
        var job = Job(svc, DdnsProvider.DigitalOcean);
        Assert.Equal(DdnsState.Updated, job.State);
        Assert.Equal(1, Patches);
        var sent = _mock.Requests.Last(r => r.Method == "PATCH");
        Assert.Equal("{\"type\":\"A\",\"data\":\"93.184.216.34\"}", sent.Body);
        Assert.Equal("198.51.100.1", job.PreviousIp);
        Assert.Equal("Changed from 198.51.100.1 to 93.184.216.34.", job.Message);

        // the same address again: nothing is read or written (it was confirmed a moment ago)
        int reads = Reads;
        await svc.RunDueAsync(Test, force: true);
        Assert.Equal(DdnsState.UpToDate, Job(svc, DdnsProvider.DigitalOcean).State);
        Assert.Equal(reads, Reads);
        Assert.Equal(1, Patches);

        // a new public address: written once more
        _publicIp = "93.184.216.35";
        await svc.RunDueAsync(Test, force: true);
        Assert.Equal(DdnsState.Updated, Job(svc, DdnsProvider.DigitalOcean).State);
        Assert.Equal(2, Patches);
        lock (_gate) Assert.Equal("93.184.216.35", _data);
    }

    [Fact]
    public async Task A_record_that_already_holds_the_address_is_only_read()
    {
        lock (_gate) _data = "93.184.216.34";
        var svc = new DdnsService();
        Assert.Null(svc.Add(DigitalOcean(), "Personal", "example.com", "example.com", "4242", "home.example.com", "A", null));
        await svc.RunDueAsync(Test, force: true);
        Assert.Equal(DdnsState.UpToDate, Job(svc, DdnsProvider.DigitalOcean).State);
        Assert.Equal(1, Reads);
        Assert.Equal(0, Patches);
    }

    [Fact]
    public async Task A_record_whose_type_changed_is_left_alone()
    {
        lock (_gate) _type = "CNAME";
        var svc = new DdnsService();
        Assert.Null(svc.Add(DigitalOcean(), "Personal", "example.com", "example.com", "4242", "home.example.com", "A", null));
        await svc.RunDueAsync(Test, force: true);
        var job = Job(svc, DdnsProvider.DigitalOcean);
        Assert.Equal(DdnsState.Error, job.State);
        Assert.Contains("isn't an A record any more (CNAME)", job.Message, StringComparison.Ordinal);
        Assert.Equal(0, Patches);
    }

    [Fact]
    public async Task A_refused_token_stops_the_job_without_showing_the_token()
    {
        var svc = new DdnsService();
        var wrong = DdnsService.Credentials.ForDigitalOcean("doWrongToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP", null, null, null);
        Assert.Null(svc.Add(wrong, "Personal", "example.com", "example.com", "4242", "home.example.com", "A", null));
        await svc.RunDueAsync(Test, force: true);
        var job = Job(svc, DdnsProvider.DigitalOcean);
        Assert.Equal(DdnsState.Error, job.State);
        Assert.Contains("refused", job.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("doWrongToken", job.Message, StringComparison.Ordinal);
        Assert.Equal(0, Patches);
    }

    [Fact]
    public async Task A_record_that_is_gone_is_reported_with_its_domain()
    {
        var svc = new DdnsService();
        Assert.Null(svc.Add(DigitalOcean(), "Personal", "example.com", "example.com", "999", "home.example.com", "A", null));
        await svc.RunDueAsync(Test, force: true);
        var job = Job(svc, DdnsProvider.DigitalOcean);
        Assert.Equal(DdnsState.Error, job.State);
        Assert.Contains("no longer exists in example.com", job.Message, StringComparison.Ordinal);
        Assert.Equal(0, _mock.Count("PATCH", "/do/"));
    }

    [Fact]
    public void Only_a_checked_domain_and_a_plain_record_number_are_taken()
    {
        var svc = new DdnsService();
        Assert.NotNull(svc.Add(DigitalOcean(), "Personal", "Example.com", "example.com", "4242", "home.example.com", "A", null));   // not the checked form
        Assert.NotNull(svc.Add(DigitalOcean(), "Personal", "../x", "x", "4242", "home.example.com", "A", null));
        Assert.NotNull(svc.Add(DigitalOcean(), "Personal", "example.com", "example.com", "0042", "home.example.com", "A", null));    // not the plain number
        Assert.NotNull(svc.Add(DigitalOcean(), "Personal", "example.com", "example.com", "0", "home.example.com", "A", null));
        Assert.NotNull(svc.Add(DigitalOcean(), "Personal", "example.com", "example.com", "home/A", "home.example.com", "A", null)); // a Hetzner key
        Assert.NotNull(svc.Add(DigitalOcean(), "Personal", "example.com", "example.com", CfRecord, "home.example.com", "A", null)); // a Cloudflare key
        Assert.NotNull(svc.Add(DigitalOcean(), "Personal", "example.com", "example.com", "4242", "home.example.com", "MX", null));
        Assert.Equal("This account has no API token.",
                     svc.Add(DdnsService.Credentials.ForDigitalOcean("", null, null, null), "Personal", "example.com", "example.com", "4242", "home.example.com", "A", null));
        Assert.Empty(svc.Jobs);
    }

    [Fact]
    public void The_saved_jobs_hold_no_token_in_the_clear()
    {
        var svc = new DdnsService();
        Assert.Null(svc.Add(DigitalOcean(), "Personal", "example.com", "example.com", "4242", "home.example.com", "A", null));
        Assert.True(svc.Has(DdnsProvider.DigitalOcean, "example.com", "4242"));
        string stored = ProfileService.Instance.GetSetting(DdnsService.SettingKey)!;
        Assert.StartsWith("enc2:", stored, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, stored, StringComparison.Ordinal);
        // inside, the job's credentials are sealed once more
        string json = SecretProtector.Unprotect(stored);
        Assert.DoesNotContain(Token, json, StringComparison.Ordinal);
        var job = JsonNode.Parse(json)!.AsArray().Single()!;
        Assert.Equal("digitalocean", job["prov"]!.GetValue<string>());
        Assert.Equal("example.com", job["zone"]!.GetValue<string>());
        Assert.Equal("4242", job["rec"]!.GetValue<string>());
        string cred = job["cred"]!.GetValue<string>();
        Assert.StartsWith("enc2:", cred, StringComparison.Ordinal);
        Assert.Equal("digitalocean", JsonNode.Parse(SecretProtector.Unprotect(cred))!["prov"]!.GetValue<string>());
    }

    // ---------------------------------------------------------------- the jobs saved before DigitalOcean

    // A Cloudflare job exactly as the builds before Hetzner wrote it (no "prov" anywhere).
    private static JsonObject OldCloudflareJob()
    {
        var cred = new DdnsService.Credentials(true, CfToken, null, null, null, null, null);
        return new JsonObject
        {
            ["id"] = "a1b2c3d4e5f60718",
            ["acct"] = "Work",
            ["acctKey"] = cred.AccountKey,
            ["zone"] = CfZone,
            ["zoneName"] = "example.net",
            ["rec"] = CfRecord,
            ["name"] = "home.example.net",
            ["type"] = "A",
            ["cred"] = cred.Seal(),
            ["ip"] = "93.184.216.34",
            ["prev"] = "",
            ["verified"] = 0,
            ["checked"] = 0,
            ["changed"] = 0,
            ["fails"] = 0,
            ["msg"] = "",
            ["state"] = "ok",
        };
    }

    // A Hetzner job as the build before DigitalOcean wrote it ("prov" last).
    private static JsonObject OldHetznerJob()
    {
        var job = OldCloudflareJob();
        job["id"] = "b1c2d3e4f5061728";
        job["acct"] = "Prod";
        job["acctKey"] = DdnsService.HetznerKeyOf(HzToken);
        job["zone"] = "7";
        job["zoneName"] = "example.com";
        job["rec"] = "home/A";
        job["name"] = "home.example.com";
        job["cred"] = DdnsService.Credentials.ForHetzner(HzToken, null, null, null).Seal();
        job["prov"] = "hetzner";
        return job;
    }

    private static void StoreJobs(params JsonObject[] jobs)
    {
        var arr = new JsonArray();
        foreach (var j in jobs) arr.Add((JsonNode)j);
        ProfileService.Instance.SetSetting(DdnsService.SettingKey, SecretProtector.Protect(arr.ToJsonString()));
    }

    [Fact]
    public async Task Jobs_saved_before_digitalocean_load_and_stay_as_they_were()
    {
        JsonObject cfOld = OldCloudflareJob(), hzOld = OldHetznerJob();
        StoreJobs((JsonObject)cfOld.DeepClone(), (JsonObject)hzOld.DeepClone());

        var svc = new DdnsService();
        Assert.Equal(2, svc.Jobs.Count);
        Assert.Equal(CfRecord, Job(svc, DdnsProvider.Cloudflare).RecordId);
        Assert.Equal("home/A", Job(svc, DdnsProvider.Hetzner).RecordId);

        // a DigitalOcean job comes along: the list is saved again, the older jobs in it unchanged
        Assert.Null(svc.Add(DigitalOcean(), "Personal", "example.com", "example.com", "4242", "home.example.com", "A", null));
        var saved = JsonNode.Parse(SecretProtector.Unprotect(ProfileService.Instance.GetSetting(DdnsService.SettingKey)!))!.AsArray();
        Assert.Equal(3, saved.Count);
        foreach (var old in new[] { cfOld, hzOld })
        {
            var again = saved.Single(j => j!["id"]!.GetValue<string>() == old["id"]!.GetValue<string>())!.AsObject();
            foreach (var key in new[] { "id", "acct", "acctKey", "zone", "zoneName", "rec", "name", "type", "cred", "ip" })
                Assert.Equal(old[key]!.ToJsonString(), again[key]!.ToJsonString());
            Assert.Equal(old.Select(p => p.Key), again.Select(p => p.Key));
        }
        Assert.False(saved.Single(j => j!["id"]!.GetValue<string>() == "a1b2c3d4e5f60718")!.AsObject().ContainsKey("prov"));

        // all three run: the Cloudflare record and the Hetzner set already hold the address (read, not written), the
        // DigitalOcean record is updated
        await svc.RunDueAsync(Test, force: true);
        Assert.Equal(DdnsState.UpToDate, Job(svc, DdnsProvider.Cloudflare).State);
        Assert.Equal(DdnsState.UpToDate, Job(svc, DdnsProvider.Hetzner).State);
        Assert.Equal(DdnsState.Updated, Job(svc, DdnsProvider.DigitalOcean).State);
        Assert.Equal(0, _mock.Count("PATCH", "/cf/"));
        Assert.Equal(0, _mock.Count("POST", "/hz/zones/7/rrsets/home/A/actions/set_records"));
        Assert.Equal(1, Patches);

        // Echoes restarted: all three are read back
        Assert.Equal(3, new DdnsService().Jobs.Count);
    }

    [Fact]
    public void A_job_of_a_provider_this_build_doesnt_know_is_skipped()
    {
        var unknown = OldCloudflareJob();
        unknown["id"] = "c1d2e3f405162738";
        unknown["zone"] = "example.org";
        unknown["rec"] = "77";
        unknown["prov"] = "vultr";
        StoreJobs(OldCloudflareJob(), unknown);
        var svc = new DdnsService();
        Assert.Equal(DdnsProvider.Cloudflare, Assert.Single(svc.Jobs).Provider);
    }

    [Fact]
    public void Removing_or_editing_one_providers_account_leaves_the_others_alone()
    {
        StoreJobs(OldCloudflareJob(), OldHetznerJob());
        var svc = new DdnsService();
        Assert.Null(svc.Add(DigitalOcean(), "Personal", "example.com", "example.com", "4242", "home.example.com", "A", null));
        Assert.Equal(3, svc.Jobs.Count);

        // the DigitalOcean account gets a new token: only its job takes it
        var newer = DdnsService.Credentials.ForDigitalOcean("doNewerToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP", null, null, null);
        Assert.Equal(1, svc.UpdateAccount(DdnsService.DigitalOceanKeyOf(Token), newer, "Personal"));
        Assert.Equal(newer.AccountKey, Job(svc, DdnsProvider.DigitalOcean).AccountKey);
        Assert.Equal(DdnsService.HetznerKeyOf(HzToken), Job(svc, DdnsProvider.Hetzner).AccountKey);

        // the account is removed: the Cloudflare and Hetzner jobs stay
        Assert.Equal(1, svc.RemoveAccount(newer.AccountKey));
        Assert.Equal(new[] { DdnsProvider.Cloudflare, DdnsProvider.Hetzner }, svc.Jobs.Select(j => j.Provider).OrderBy(p => p).ToArray());
        // the same token is another fingerprint for each provider
        Assert.NotEqual(DdnsService.DigitalOceanKeyOf(Token), DdnsService.HetznerKeyOf(Token));
    }
}
