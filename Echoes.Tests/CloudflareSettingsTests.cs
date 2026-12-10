using System.Text.Json;
using System.Text.Json.Nodes;
using Echoes.ViewModels;

namespace Echoes.Tests;

/// <summary>
/// The Cloudflare settings that live off the zone-settings endpoint: the dashboard link for gRPC (it has no API), how
/// bot switches are sent, who Certificate Transparency alerts reach, and the Managed Transforms / URL normalization
/// requests and answers.
/// </summary>
public sealed class CloudflareSettingsTests
{
    private const string Account = "0123456789abcdef0123456789abcdef";
    private const string Home = "https://dash.cloudflare.com/";

    // ---------------------------------------------------------------- gRPC: the dashboard link

    [Fact]
    public void DashboardUrl_GoodIds_OpenTheZonesPage()
        => Assert.Equal($"https://dash.cloudflare.com/{Account}/example.com/network",
                        CloudflareViewModel.DashboardUrl(Account, "example.com", "network"));

    [Theory]
    [InlineData("", "example.com")]
    [InlineData("0123456789abcdef", "example.com")]                    // too short for an account id
    [InlineData("0123456789abcdef0123456789abcdeg", "example.com")]    // not hex
    [InlineData(Account, "")]
    [InlineData(Account, "localhost")]                                  // no dot
    [InlineData(Account, "example.com/../../profile")]
    [InlineData(Account, "example.com?next=https://evil.test")]
    [InlineData(Account, "example.com#x")]
    [InlineData(Account, "user@example.com")]
    [InlineData(Account, "exa mple.com")]
    [InlineData(Account, "ex\u0430mple.com")]                           // a Cyrillic "a"
    public void DashboardUrl_AnythingOdd_OpensTheDashboardHome(string account, string zone)
        => Assert.Equal(Home, CloudflareViewModel.DashboardUrl(account, zone, "network"));

    // ---------------------------------------------------------------- bots

    [Fact]
    public void BotValue_BooleanSwitch_IsSentAsABool()
    {
        var fight = new CfSetting("fight_mode", "Bot Fight Mode", "", CfSettingKind.Toggle) { OnValue = "true", OffValue = "false" };
        Assert.Equal(JsonValueKind.True, CloudflareViewModel.BotValue(fight, "true").GetValueKind());
        Assert.Equal(JsonValueKind.False, CloudflareViewModel.BotValue(fight, "false").GetValueKind());
    }

    [Fact]
    public void BotValue_TextSwitchAndChoice_AreSentAsText()
    {
        var labyrinth = new CfSetting("crawler_protection", "AI Labyrinth", "", CfSettingKind.Toggle) { OnValue = "enabled", OffValue = "disabled" };
        Assert.Equal("enabled", CloudflareViewModel.BotValue(labyrinth, "enabled").GetValue<string>());
        Assert.Equal("disabled", CloudflareViewModel.BotValue(labyrinth, "disabled").GetValue<string>());

        var ai = new CfSetting("ai_bots_protection", "Block AI crawlers", "", CfSettingKind.Choice);
        Assert.Equal("only_on_ad_pages", CloudflareViewModel.BotValue(ai, "only_on_ad_pages").GetValue<string>());
    }

    // ---------------------------------------------------------------- Certificate Transparency alerts

    [Fact]
    public void CtNote_FreeAndPro_ReachTheMembers_WhenOn()
    {
        Assert.Equal("Alerts go to the account's members.", CloudflareViewModel.CtNote(CfPlan.Free, on: true, emails: 0));
        Assert.Equal("Alerts go to the account's members.", CloudflareViewModel.CtNote(CfPlan.Pro, on: true, emails: 3));
        Assert.Equal(string.Empty, CloudflareViewModel.CtNote(CfPlan.Free, on: false, emails: 0));
    }

    [Fact]
    public void CtNote_BusinessAndUp_NameTheAddresses()
    {
        Assert.Equal("Alerts go to the 1 address set in the dashboard.", CloudflareViewModel.CtNote(CfPlan.Business, on: true, emails: 1));
        Assert.Equal("Alerts go to the 2 addresses set in the dashboard.", CloudflareViewModel.CtNote(CfPlan.Enterprise, on: false, emails: 2));
        Assert.StartsWith("No address set yet", CloudflareViewModel.CtNote(CfPlan.Business, on: true, emails: 0));
    }

    // ---------------------------------------------------------------- Managed Transforms

    [Fact]
    public void ParseManagedHeaders_ReadsTheList()
    {
        var list = JsonNode.Parse("""
            [
              {"id": "add_visitor_location_headers", "enabled": true, "has_conflict": false},
              {"id": "add_true_client_ip_headers", "enabled": false, "has_conflict": true,
               "conflicts_with": ["remove_visitor_ip_headers", "Bad Id!", 7]},
              {"id": "remove_x-powered-by_header", "enabled": "yes"}
            ]
            """);
        var items = CloudflareViewModel.ParseManagedHeaders(list);

        Assert.Equal(new[] { "add_visitor_location_headers", "add_true_client_ip_headers", "remove_x-powered-by_header" },
                     items.Select(h => h.Id));
        Assert.True(items[0].Enabled);
        Assert.False(items[0].HasConflict);
        Assert.True(items[1].HasConflict);
        Assert.Equal(new[] { "remove_visitor_ip_headers" }, items[1].ConflictsWith);   // only the well-formed ids
        Assert.False(items[2].Enabled);                                                 // "yes" isn't true
    }

    [Theory]
    [InlineData("""[{"id": "Add_Headers", "enabled": true}]""")]           // upper case
    [InlineData("""[{"id": "add headers", "enabled": true}]""")]           // a space
    [InlineData("""[{"id": "add_h\u0435aders", "enabled": true}]""")]      // a Cyrillic "e" (JSON escape)
    [InlineData("""[{"id": "", "enabled": true}]""")]
    [InlineData("""[{"enabled": true}]""")]
    [InlineData("""["add_security_headers"]""")]
    [InlineData("""{"id": "add_security_headers"}""")]
    [InlineData("null")]
    public void ParseManagedHeaders_SkipsWhatIsntAPlainId(string json)
        => Assert.Empty(CloudflareViewModel.ParseManagedHeaders(JsonNode.Parse(json)));

    [Fact]
    public void ParseManagedHeaders_CutsAnOverlongList()
    {
        var list = new JsonArray(Enumerable.Range(0, 80).Select(i => (JsonNode)new JsonObject { ["id"] = $"t{i}", ["enabled"] = false }).ToArray());
        Assert.Equal(50, CloudflareViewModel.ParseManagedHeaders(list).Count);
    }

    [Theory]
    [InlineData("add_security_headers", "Add security headers")]
    [InlineData("remove_x-powered-by_header", "Remove \"X-Powered-By\" headers")]
    [InlineData("add_waf_content_scan_status_header", "Add WAF content scan status header")]   // not known: from its id
    [InlineData("strip_ip_and_tls_bits", "Strip IP and TLS bits")]
    public void ManagedHeaderText_Titles(string id, string title)
        => Assert.Equal(title, CloudflareViewModel.ManagedHeaderText(id).Title);

    [Fact]
    public void ManagedHeaderBody_SendsOneTransform_InItsList()
    {
        Assert.Equal("""{"managed_request_headers":[{"id":"add_visitor_location_headers","enabled":true}]}""",
                     CloudflareViewModel.ManagedHeaderBody("add_visitor_location_headers", true, response: false).ToJsonString());
        Assert.Equal("""{"managed_response_headers":[{"id":"add_security_headers","enabled":false}]}""",
                     CloudflareViewModel.ManagedHeaderBody("add_security_headers", false, response: true).ToJsonString());
    }

    // ---------------------------------------------------------------- URL normalization

    [Fact]
    public void NormalizationBody_CarriesBothFields()
        => Assert.Equal("""{"scope":"both","type":"rfc3986"}""", CloudflareViewModel.NormalizationBody("both", "rfc3986").ToJsonString());

    [Fact]
    public void Transforms_NormalizationRows_OfferWhatTheApiTakes()
    {
        var t = new CfTransforms();
        Assert.Equal(new[] { "none", "incoming", "both" }, t.NormalizeScope.Options.Select(o => o.Value));
        Assert.Equal(new[] { "cloudflare", "rfc3986" }, t.NormalizeType.Options.Select(o => o.Value));
        Assert.Equal(new[] { t.NormalizeScope, t.NormalizeType }, t.NormalizeRows);
    }
}
