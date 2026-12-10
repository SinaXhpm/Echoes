using System.Text.Json.Nodes;
using Echoes.Helpers;
using Echoes.Tests.Support;
using Echoes.ViewModels;

namespace Echoes.Tests;

/// <summary>
/// Multi-select on the Cloudflare DNS records: the batch requests behind the bulk actions (a stand-in answers for
/// Cloudflare's API), and the rules the list and its bar follow (what counts as checked, Shift+click ranges, which
/// records a bulk proxy change touches).
/// </summary>
[Collection(HetznerCollection.Name)]   // points CloudflareApi.BaseUrl at the stand-in, like the other API tests
public sealed class CloudflareSelectionTests : IDisposable
{
    private static CancellationToken Test => TestContext.Current.CancellationToken;

    private const string Token = "cfSelectionTestToken0123456789abcdefghij";
    private const string Zone = "0123456789abcdef0123456789abcdef";
    private const string BatchPath = "/cf/zones/" + Zone + "/dns_records/batch";

    private readonly string _savedCf = CloudflareApi.BaseUrl;
    private readonly List<MockHttp> _mocks = new();

    public void Dispose()
    {
        CloudflareApi.BaseUrl = _savedCf;
        foreach (var m in _mocks) m.Dispose();
    }

    // a stand-in for Cloudflare's API, and a client pointed at it
    private CloudflareApi Serve(Func<MockHttp.Request, MockHttp.Response> handler, out MockHttp mock)
    {
        mock = new MockHttp(handler);
        _mocks.Add(mock);
        CloudflareApi.BaseUrl = mock.Root + "/cf";
        return CloudflareApi.Create(true, Token, null, null, null, null, null);
    }

    private static string RecordId(int i) => i.ToString("x32");

    private static List<JsonObject> DeleteOps(int n)
        => Enumerable.Range(1, n).Select(i => new JsonObject { ["id"] = RecordId(i) }).ToList();

    private static string Ok(JsonNode? result) => new JsonObject
    {
        ["success"] = true, ["errors"] = new JsonArray(), ["messages"] = new JsonArray(), ["result"] = result,
    }.ToJsonString();

    // answers a batch with the records it names, as Cloudflare does
    private static MockHttp.Response Echo(MockHttp.Request req)
    {
        var result = new JsonObject();
        foreach (var (kind, items) in JsonNode.Parse(req.Body)!.AsObject())
        {
            var records = new JsonArray();
            foreach (var item in items!.AsArray())
                records.Add(new JsonObject
                {
                    ["id"] = item!["id"]!.GetValue<string>(), ["type"] = "A", ["name"] = "a.example.com",
                    ["content"] = "192.0.2.1", ["proxied"] = item["proxied"]?.GetValue<bool>() ?? false, ["ttl"] = 1,
                });
            result[kind] = records;
        }
        return MockHttp.Response.Json(Ok(result));
    }

    private static JsonArray Items(MockHttp.Request req, string kind) => JsonNode.Parse(req.Body)![kind]!.AsArray();

    private static CfRecord Rec(int i, string type = "A", bool proxied = false, bool isChecked = false) => new()
    {
        Id = RecordId(i), Type = type, Name = $"r{i}.example.com", Content = "192.0.2.1", Proxied = proxied,
        Proxiable = CloudflareBackup.Proxiable(type), IsChecked = isChecked,
    };

    // ---------------------------------------------------------------- the batch requests

    [Fact]
    public async Task Batch_GoesIn200s_OneRequestAfterAnother()
    {
        var api = Serve(Echo, out var mock);
        var progress = new List<int>();

        var outcome = await CloudflareViewModel.RunBatchAsync(api, Zone, "deletes", DeleteOps(450), progress.Add, Test);

        Assert.Equal(450, outcome.Done);
        Assert.Equal(string.Empty, outcome.Error);
        Assert.Equal(new[] { 200, 400, 450 }, progress);
        Assert.Equal(450, outcome.Records.Count);

        var posts = mock.Requests;
        Assert.All(posts, r =>
        {
            Assert.Equal("POST", r.Method);
            Assert.Equal(BatchPath, r.Path);
            Assert.Equal("Bearer " + Token, r.Authorization);
            Assert.Single(JsonNode.Parse(r.Body)!.AsObject());   // nothing but the deletes
        });
        Assert.Equal(new[] { 200, 200, 50 }, posts.Select(r => Items(r, "deletes").Count));
        // every change once, in order
        Assert.Equal(Enumerable.Range(1, 450).Select(RecordId),
                     posts.SelectMany(r => Items(r, "deletes").Select(x => x!["id"]!.GetValue<string>())));
    }

    [Fact]
    public async Task Batch_StopsAtTheFirstFailure_AndCountsWhatWentThrough()
    {
        int posts = 0;
        var api = Serve(req => Interlocked.Increment(ref posts) == 2
            ? MockHttp.Response.Json("{\"success\":false,\"errors\":[{\"code\":81044,\"message\":\"Record does not exist.\"}],\"messages\":[],\"result\":null}", 400)
            : Echo(req), out var mock);

        var outcome = await CloudflareViewModel.RunBatchAsync(api, Zone, "deletes", DeleteOps(450), null, Test);

        Assert.Equal(200, outcome.Done);   // each request is all or nothing: the first one's 200
        Assert.Contains("Record does not exist", outcome.Error);
        Assert.False(outcome.NoAnswer);
        Assert.Equal(2, mock.Count("POST", "/cf/"));   // the third never went
    }

    [Fact]
    public async Task Batch_WithoutAnAnswer_SaysSo()
    {
        // a server that's gone: the request gets no answer at all (Cloudflare might have applied it)
        var gone = new MockHttp(Echo);
        string root = gone.Root;
        gone.Dispose();
        CloudflareApi.BaseUrl = root + "/cf";
        var api = CloudflareApi.Create(true, Token, null, null, null, null, null);

        var ops = new List<JsonObject> { new() { ["id"] = RecordId(1), ["proxied"] = true } };
        var outcome = await CloudflareViewModel.RunBatchAsync(api, Zone, "patches", ops, null, Test);

        Assert.Equal(0, outcome.Done);
        Assert.True(outcome.NoAnswer);
        Assert.NotEqual(string.Empty, outcome.Error);
    }

    [Fact]
    public async Task Batch_ReadsOnlyWellFormedRecordsFromTheAnswer()
    {
        string answer = Ok(new JsonObject
        {
            ["patches"] = new JsonArray(
                new JsonObject { ["id"] = RecordId(1), ["type"] = "A", ["name"] = "a.example.com", ["content"] = "192.0.2.1", ["proxied"] = true, ["ttl"] = 1 },
                new JsonObject { ["id"] = "not-an-id", ["type"] = "A" },
                JsonValue.Create(7)),
        });
        var api = Serve(_ => MockHttp.Response.Json(answer), out var mock);
        var ops = new List<JsonObject> { new() { ["id"] = RecordId(1), ["proxied"] = true } };

        var outcome = await CloudflareViewModel.RunBatchAsync(api, Zone, "patches", ops, null, Test);

        Assert.Equal(1, outcome.Done);
        var rec = Assert.Single(outcome.Records);
        Assert.Equal(RecordId(1), rec.Id);
        Assert.True(rec.Proxied);
        // the patch names the record and the one field that changes (the batch leaves the others as they are)
        var item = Assert.Single(Items(Assert.Single(mock.Requests), "patches"))!.AsObject();
        Assert.Equal(new[] { "id", "proxied" }, item.Select(p => p.Key));
    }

    [Fact]
    public async Task Batch_AnAnswerOfAnotherShape_StillCountsAsDone()
    {
        var api = Serve(_ => MockHttp.Response.Json("{\"success\":true,\"errors\":[],\"messages\":[],\"result\":[1,2,3]}"), out _);

        var outcome = await CloudflareViewModel.RunBatchAsync(api, Zone, "deletes", DeleteOps(3), null, Test);

        Assert.Equal(3, outcome.Done);
        Assert.Equal(string.Empty, outcome.Error);
        Assert.Empty(outcome.Records);
    }

    // ---------------------------------------------------------------- the list's rules

    [Fact]
    public void Counts_TheCheckedRecords_ShownOrHidden()
    {
        var a = Rec(1);
        var txt = Rec(2, "TXT");
        var cname = Rec(3, "CNAME");
        var mx = Rec(4, "MX");
        var all = new[] { a, txt, cname, mx };
        var shown = new[] { a, txt };   // the search hides the other two

        Assert.Equal(new CloudflareViewModel.CheckCounts(0, 0, 0, false), CloudflareViewModel.CountChecked(all, shown));

        a.IsChecked = true;   // some of the shown ones: the bar's box is mixed
        Assert.Equal(new CloudflareViewModel.CheckCounts(1, 0, 1, null), CloudflareViewModel.CountChecked(all, shown));

        txt.IsChecked = true;   // TXT can't be proxied
        Assert.Equal(new CloudflareViewModel.CheckCounts(2, 0, 1, true), CloudflareViewModel.CountChecked(all, shown));

        cname.IsChecked = true;
        mx.IsChecked = true;   // hidden ones count too
        Assert.Equal(new CloudflareViewModel.CheckCounts(4, 2, 2, true), CloudflareViewModel.CountChecked(all, shown));

        // nothing shown: all of them hidden, and the box unchecked
        Assert.Equal(new CloudflareViewModel.CheckCounts(4, 4, 2, false), CloudflareViewModel.CountChecked(all, Array.Empty<CfRecord>()));
    }

    [Fact]
    public void ShiftClick_SetsTheRangeFromTheAnchor()
    {
        var shown = Enumerable.Range(1, 5).Select(i => Rec(i)).ToList();
        bool[] State() => shown.Select(r => r.IsChecked).ToArray();

        CloudflareViewModel.SetRange(shown, shown[3], shown[1], true);   // upwards, both ends included
        Assert.Equal(new[] { false, true, true, true, false }, State());

        CloudflareViewModel.SetRange(shown, shown[1], shown[2], false);   // a range unchecks too
        Assert.Equal(new[] { false, false, false, true, false }, State());

        CloudflareViewModel.SetRange(shown, Rec(9), shown[4], true);   // the anchor is hidden now: just the record
        Assert.Equal(new[] { false, false, false, true, true }, State());

        CloudflareViewModel.SetRange(shown, null, shown[0], true);   // no anchor yet
        Assert.Equal(new[] { true, false, false, true, true }, State());

        var hidden = Rec(10);
        CloudflareViewModel.SetRange(shown, shown[0], hidden, true);   // a record that isn't shown: only itself
        Assert.True(hidden.IsChecked);
        Assert.Equal(new[] { true, false, false, true, true }, State());
    }

    [Fact]
    public void BulkProxy_TouchesOnlyTheRecordsItWouldChange()
    {
        var dnsOnly = Rec(1, isChecked: true);
        var proxied = Rec(2, proxied: true, isChecked: true);
        var txt = Rec(3, "TXT", isChecked: true);
        var notChecked = Rec(4);
        var busy = Rec(5, isChecked: true);
        busy.IsBusy = true;
        var all = new[] { dnsOnly, proxied, txt, notChecked, busy };

        Assert.Equal(new[] { dnsOnly }, CloudflareViewModel.ProxyTargets(all, on: true));
        Assert.Equal(new[] { proxied }, CloudflareViewModel.ProxyTargets(all, on: false));
    }

    [Fact]
    public void BulkProxy_TakesCloudflaresAnswer_ElseJustTheNewState()
    {
        var one = Rec(1);
        one.Ttl = 300;
        var two = Rec(2);
        two.Ttl = 300;
        var answer = Rec(1, proxied: true);
        answer.Ttl = 1;   // a proxied record's TTL is Auto
        answer.Content = "192.0.2.9";

        CloudflareViewModel.ApplyPatched(new[] { one, two }, new[] { answer }, on: true);

        Assert.True(one.Proxied);
        Assert.Equal(1, one.Ttl);
        Assert.Equal("192.0.2.9", one.Content);
        Assert.True(two.Proxied);   // missing from the answer: only the proxied state changes
        Assert.Equal(300, two.Ttl);
    }

    // ---------------------------------------------------------------- delete all records

    [Fact]
    public void DeleteAll_ChecksEveryRecord_AndKeepsTheEarlierChecks()
    {
        var one = Rec(1, isChecked: true);
        var two = Rec(2);
        var busy = Rec(3);
        busy.IsBusy = true;   // checked too (the delete skips it, as for any checked record)
        var all = new[] { one, two, busy };

        var before = CloudflareViewModel.CheckEvery(all);

        Assert.All(all, r => Assert.True(r.IsChecked));
        Assert.Equal(new[] { one }, before);
    }

    [Fact]
    public void DeleteQuestion_SaysAll_OnlyWhenEveryRecordIsChecked()
    {
        Assert.Equal("Delete all 42 records of example.com? This can't be undone. Use Backup first to keep a copy.",
                     CloudflareViewModel.DeleteQuestion(42, 40, 42, "example.com", truncated: false));
        Assert.Equal("Delete the 1,000 loaded records of example.com? This can't be undone. Use Backup first to keep a copy.",
                     CloudflareViewModel.DeleteQuestion(1000, 0, 1000, "example.com", truncated: true));
        Assert.Equal("Delete all 2 records? This can't be undone. Use Backup first to keep a copy.",
                     CloudflareViewModel.DeleteQuestion(2, 0, 2, null, truncated: false));

        // not all of them, or the zone's only record: the plain question
        Assert.Equal("Delete 41 records, 3 of them hidden?", CloudflareViewModel.DeleteQuestion(41, 3, 42, "example.com", false));
        Assert.Equal("Delete 2 records?", CloudflareViewModel.DeleteQuestion(2, 0, 5, "example.com", false));
        Assert.Equal("Delete 1 record?", CloudflareViewModel.DeleteQuestion(1, 0, 1, "example.com", false));
    }
}
