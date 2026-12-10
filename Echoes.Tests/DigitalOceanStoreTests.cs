using System.Text;
using System.Text.Json.Nodes;
using Echoes.Helpers;

namespace Echoes.Tests;

/// <summary>
/// Where the DigitalOcean tool keeps its accounts (sealed with the device key, in the test folder's profile), what a
/// stored list may hold, and how a backup restore brings accounts in (marked restored, proxies off).
/// </summary>
[Collection(HetznerCollection.Name)]
public sealed class DigitalOceanStoreTests
{
    private const string Token = "doStoreTestToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL";

    private sealed class MemorySettings : ISettings
    {
        public readonly Dictionary<string, string> Values = new();
        public string? GetSetting(string key) => Values.TryGetValue(key, out var v) ? v : null;
        public void SetSetting(string key, string? value) { if (value is null) Values.Remove(key); else Values[key] = value; }
        public void Remove(string key) => Values.Remove(key);
        public bool GetBool(string key, bool def = false) => Values.TryGetValue(key, out var v) ? v == "true" : def;
        public void SetBool(string key, bool value) => Values[key] = value ? "true" : "false";
        public int GetInt(string key, int def = 0) => Values.TryGetValue(key, out var v) && int.TryParse(v, out int i) ? i : def;
        public void SetMany(params (string key, string? value)[] items) { foreach (var (k, v) in items) SetSetting(k, v); }
    }

    private static DoAccountData Account(string name = "Personal") => new()
    {
        Id = DigitalOceanStore.NewId(),
        Name = name,
        Token = Token,
        UseProxy = true,
        Proxy = "127.0.0.1:1080",
        ProxyUser = "me",
        ProxyPass = "proxySecret",
    };

    private static string Entry(string id, string name, string? token)
    {
        var o = new JsonObject { ["id"] = id, ["name"] = name };
        if (token != null) o["token"] = token;
        return o.ToJsonString();
    }

    [Fact]
    public void Accounts_are_stored_sealed_and_read_back()
    {
        var store = new MemorySettings();
        var a = Account();
        a.ReadOnly = true;
        Assert.True(DigitalOceanStore.Save(store, new[] { a }));
        string stored = store.GetSetting(DigitalOceanStore.SettingKey)!;
        Assert.StartsWith("enc2:", stored, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, stored, StringComparison.Ordinal);
        Assert.DoesNotContain("proxySecret", stored, StringComparison.Ordinal);

        var back = Assert.Single(DigitalOceanStore.Load(store, out var result));
        Assert.Equal(DigitalOceanStore.LoadResult.Ok, result);
        Assert.Equal(a.Id, back.Id);
        Assert.Equal("Personal", back.Name);
        Assert.Equal(Token, back.Token);
        Assert.True(back.UseProxy);
        Assert.Equal("127.0.0.1:1080", back.Proxy);
        Assert.Equal("me", back.ProxyUser);
        Assert.Equal("proxySecret", back.ProxyPass);
        Assert.True(back.ReadOnly);
        Assert.False(back.Restored);

        // the last one removed: nothing stays behind
        Assert.True(DigitalOceanStore.Save(store, Array.Empty<DoAccountData>()));
        Assert.Null(store.GetSetting(DigitalOceanStore.SettingKey));
    }

    [Fact]
    public void A_list_this_install_did_not_seal_is_treated_as_restored()
    {
        var store = new MemorySettings();
        store.SetSetting(DigitalOceanStore.SettingKey, DigitalOceanStore.ToJson(new[] { Account() }));   // plain JSON, as hand-made
        Assert.True(Assert.Single(DigitalOceanStore.Load(store, out _)).Restored);

        // sealed with another install's key: it can never open here
        store.SetSetting(DigitalOceanStore.SettingKey, "enc2:" + Convert.ToBase64String(new byte[64]));
        Assert.Empty(DigitalOceanStore.Load(store, out var result));
        Assert.Equal(DigitalOceanStore.LoadResult.Lost, result);
    }

    [Fact]
    public void Entries_without_a_usable_token_are_left_out()
    {
        string json = "{\"v\":1,\"accounts\":[" + string.Join(",",
            Entry("a", "ok", Token),
            Entry("b", "bad", "has space"),
            Entry("c", "none", null),
            Entry("a", "same id", Token + "x"),
            Entry("d", "not ascii", "tokén"),
            "7",
            "null") + "]}";
        var list = DigitalOceanStore.FromJson(json);
        Assert.Equal(new[] { "ok", "same id" }, list.Select(a => a.Name).ToArray());
        Assert.Equal(2, list.Select(a => a.Id).Distinct().Count());
        Assert.Equal("a", list[0].Id);

        // at most MaxAccounts are taken
        string many = "{\"v\":1,\"accounts\":[" + string.Join(",", Enumerable.Range(0, 25).Select(i => Entry("id" + i, "n" + i, Token))) + "]}";
        Assert.Equal(DigitalOceanStore.MaxAccounts, DigitalOceanStore.FromJson(many).Count);

        Assert.Empty(DigitalOceanStore.FromJson("not json"));
        Assert.Empty(DigitalOceanStore.FromJson("[]"));
    }

    [Fact]
    public void A_backups_accounts_come_in_restored_with_their_proxy_off()
    {
        var disabled = new List<string>();
        string? rewritten = DigitalOceanStore.DisarmJson(DigitalOceanStore.ToJson(new[] { Account(), Account("Work") }), disabled);
        Assert.NotNull(rewritten);
        var list = DigitalOceanStore.FromJson(rewritten);
        Assert.Equal(2, list.Count);
        Assert.All(list, a => Assert.True(a.Restored));
        Assert.All(list, a => Assert.False(a.UseProxy));
        Assert.All(list, a => Assert.Equal(Token, a.Token));              // the token itself comes along (one tick resumes)
        Assert.All(list, a => Assert.Equal("127.0.0.1:1080", a.Proxy));   // and the proxy address, only switched off
        Assert.Contains(DigitalOceanStore.SettingKey, disabled);
        Assert.Contains(DigitalOceanStore.SettingKey + "/proxy", disabled);

        // no account had a proxy on: only the confirmation is said
        var noProxy = Account();
        noProxy.UseProxy = false;
        var disabled2 = new List<string>();
        Assert.NotNull(DigitalOceanStore.DisarmJson(DigitalOceanStore.ToJson(new[] { noProxy }), disabled2));
        Assert.Equal(new[] { DigitalOceanStore.SettingKey }, disabled2);

        Assert.Null(DigitalOceanStore.DisarmJson("{\"nothing\":1}", disabled));
    }

    [Fact]
    public void A_backup_restore_disarms_the_accounts_it_carries()
    {
        // as ExportForBackup carries a sealed value: "bak1:" + base64 of the plain JSON
        string carried = "bak1:" + Convert.ToBase64String(Encoding.UTF8.GetBytes(DigitalOceanStore.ToJson(new[] { Account() })));
        var backup = new JsonObject
        {
            ["settings"] = new JsonObject { [DigitalOceanStore.SettingKey] = carried, ["digitalocean.tab"] = "2" },
            ["knownHosts"] = new JsonObject(),
            ["history"] = new JsonObject(),
        }.ToJsonString();
        try
        {
            var report = ProfileService.Instance.ImportBackup(backup);
            Assert.Contains(DigitalOceanStore.SettingKey, report.DisabledToggles);
            Assert.Contains(DigitalOceanStore.SettingKey + "/proxy", report.DisabledToggles);

            string stored = ProfileService.Instance.GetSetting(DigitalOceanStore.SettingKey)!;
            Assert.StartsWith("enc2:", stored, StringComparison.Ordinal);   // sealed again with this install's key
            var a = Assert.Single(DigitalOceanStore.Load(ProfileService.Instance, out _));
            Assert.True(a.Restored);
            Assert.False(a.UseProxy);
            Assert.Equal(Token, a.Token);
        }
        finally
        {
            ProfileService.Instance.Remove(DigitalOceanStore.SettingKey);
            ProfileService.Instance.Remove("digitalocean.tab");
        }
    }
}
