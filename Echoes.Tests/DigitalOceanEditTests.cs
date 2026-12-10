using System.Text.Json.Nodes;
using Echoes.ViewModels;

namespace Echoes.Tests;

/// <summary>
/// What a save of the DigitalOcean tool sends, without its screens: a firewall update that keeps everything the editor
/// doesn't change, a rule draft put on rules that changed elsewhere, record bodies with only the fields that changed, the
/// checks on record values and host names, and the zone file as it is shown.
/// </summary>
[Collection(HetznerCollection.Name)]
public sealed class DigitalOceanEditTests
{
    private const string FirewallId = "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0";
    private static readonly Dictionary<long, string> Names = new() { [101] = "web-1", [202] = "bastion-1" };

    private static DoRule In(string port, string ip) => DoRule.New("in", "tcp", port, new[] { ip });

    // as DigitalOcean answers for a firewall (its id is FirewallId)
    private static JsonObject Firewall() => JsonNode.Parse("""
        {"id":"0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0","name":"web","status":"succeeded","created_at":"2024-01-02T03:04:05Z",
         "pending_changes":[{"droplet_id":101,"removing":false,"status":"waiting"}],
         "inbound_rules":[{"protocol":"tcp","ports":"22","sources":{"addresses":["198.51.100.7/32"],"droplet_ids":[202],"tags":["bastion"]}},
                          {"protocol":"tcp","ports":"443","sources":{"load_balancer_uids":["4de7ac8b-495b-4884-9a69-1050c6793cd6"]}}],
         "outbound_rules":[{"protocol":"udp","ports":"53","destinations":{"addresses":["0.0.0.0/0","::/0"]}}],
         "droplet_ids":[101,303],"tags":["prod"],"future_setting":{"kept":true}}
        """)!.AsObject();

    // ---------------------------------------------------------------- the firewall update (PUT replaces it whole)

    [Fact]
    public void A_firewall_update_keeps_everything_the_editor_doesnt_change()
    {
        var fresh = Firewall();
        string before = fresh.ToJsonString();
        var fw = DoFirewall.From(fresh, Names);
        Assert.NotNull(fw);
        var draft = fw.Rules.Append(DoRule.New("in", "tcp", "80", new[] { "0.0.0.0/0" })).ToList();

        var body = DigitalOceanViewModel.BuildFirewallBody(fresh, draft);
        Assert.NotNull(body);
        // what only DigitalOcean writes stays out
        foreach (var key in new[] { "id", "status", "created_at", "pending_changes" })
            Assert.False(body.ContainsKey(key), key);
        // the rest goes back as it was: the droplets and tags it applies to, and what this build doesn't know
        foreach (var key in new[] { "name", "droplet_ids", "tags", "future_setting" })
            Assert.True(JsonNode.DeepEquals(fresh[key], body[key]), key);
        var inbound = body["inbound_rules"]!.AsArray();
        Assert.Equal(3, inbound.Count);
        // a rule's droplets, tags and load balancers go back with it
        Assert.True(JsonNode.DeepEquals(fresh["inbound_rules"]![0], inbound[0]));
        Assert.True(JsonNode.DeepEquals(fresh["inbound_rules"]![1], inbound[1]));
        Assert.Equal("{\"protocol\":\"tcp\",\"ports\":\"80\",\"sources\":{\"addresses\":[\"0.0.0.0/0\"]}}", inbound[2]!.ToJsonString());
        Assert.True(JsonNode.DeepEquals(fresh["outbound_rules"], body["outbound_rules"]));

        Assert.Equal(before, fresh.ToJsonString());   // the read itself is left as it was
        Assert.Null(DigitalOceanViewModel.BuildFirewallBody(new JsonObject { ["id"] = FirewallId }, draft));   // the update needs a name
        // droplets or tags missing (a token that can't read them): an update would take the firewall off them
        foreach (var key in new[] { "droplet_ids", "tags" })
        {
            var partial = Firewall();
            partial.Remove(key);
            Assert.Null(DigitalOceanViewModel.BuildFirewallBody(partial, draft));
            partial[key] = null;
            Assert.Null(DigitalOceanViewModel.BuildFirewallBody(partial, draft));
        }
        // empty lists are a firewall on nothing yet: that is saved
        var bare = Firewall();
        bare["droplet_ids"] = new JsonArray();
        bare["tags"] = new JsonArray();
        Assert.NotNull(DigitalOceanViewModel.BuildFirewallBody(bare, draft));
    }

    [Fact]
    public void An_edited_rule_keeps_what_the_editor_doesnt_show()
    {
        var rule = DoRule.From(JsonNode.Parse("""
            {"protocol":"tcp","ports":"22","sources":{"addresses":["198.51.100.7/32"],"droplet_ids":[202],"tags":["bastion"]},
             "action":"allow","x_new":1}
            """), "in", Names);
        Assert.NotNull(rule);
        string original = rule.ToJson().ToJsonString();

        // the port changed, the addresses as they were
        var port = rule.With("in", "tcp", "2222", null).ToJson();
        Assert.Equal("2222", port["ports"]!.GetValue<string>());
        Assert.Equal("[\"198.51.100.7/32\"]", port["sources"]!["addresses"]!.ToJsonString());
        Assert.Equal("[202]", port["sources"]!["droplet_ids"]!.ToJsonString());
        Assert.Equal("[\"bastion\"]", port["sources"]!["tags"]!.ToJsonString());
        Assert.Equal("allow", port["action"]!.GetValue<string>());
        Assert.Equal(1, port["x_new"]!.GetValue<int>());
        Assert.Equal(new[] { "bastion-1", "tag bastion" }, rule.With("in", "tcp", "2222", null).Others);

        // every address taken out: the droplets and tags still make it a rule
        var noAddresses = rule.With("in", "tcp", "22", Array.Empty<string>()).ToJson();
        Assert.Null(noAddresses["sources"]!["addresses"]);
        Assert.Equal("[202]", noAddresses["sources"]!["droplet_ids"]!.ToJsonString());

        // made outbound: its targets become destinations
        var outbound = rule.With("out", "tcp", "22", new[] { "203.0.113.0/24" }).ToJson();
        Assert.Null(outbound["sources"]);
        Assert.Equal("[\"203.0.113.0/24\"]", outbound["destinations"]!["addresses"]!.ToJsonString());
        Assert.Equal("[202]", outbound["destinations"]!["droplet_ids"]!.ToJsonString());

        Assert.Equal(original, rule.ToJson().ToJsonString());
    }

    [Fact]
    public void A_rule_this_build_cant_read_makes_the_firewall_read_only_here()
    {
        var gre = Firewall();
        gre["inbound_rules"]!.AsArray().Add((JsonNode)new JsonObject { ["protocol"] = "gre", ["sources"] = new JsonObject() });
        Assert.True(DoFirewall.From(gre, Names)?.HasUnreadableRules);

        var notAList = Firewall();
        notAList["inbound_rules"] = new JsonObject();
        Assert.True(DoFirewall.From(notAList, Names)?.HasUnreadableRules);

        Assert.False(DoFirewall.From(Firewall(), Names)?.HasUnreadableRules);
    }

    [Fact]
    public void Rules_and_firewalls_are_read_for_the_screen()
    {
        var deny = DoRule.From(JsonNode.Parse("""{"protocol":"tcp","ports":"22","sources":{"addresses":["0.0.0.0/0"]},"action":"deny"}"""), "in", Names);
        Assert.NotNull(deny);
        Assert.True(deny.Deny);
        Assert.Equal("Deny in TCP 22 from any IPv4", deny.Summary);
        Assert.Null(DoRule.From(JsonNode.Parse("""{"protocol":"tcp","ports":"22","sources":{"addresses":["0.0.0.0/0"]},"action":"drop"}"""), "in", Names));
        // a target kind this build doesn't know is named (the rule isn't from nowhere); an empty one isn't
        var newer = DoRule.From(JsonNode.Parse("""{"protocol":"tcp","ports":"5432","sources":{"vpc_ids":["5a4981aa-9653-4bd1-bef5-d6bff52042e4"],"other_ids":[],"addresses":[]}}"""), "in", Names);
        Assert.NotNull(newer);
        Assert.Equal(new[] { "other: vpc_ids" }, newer.Others);
        Assert.True(newer.HasOthers);

        var fw = DoFirewall.From(Firewall(), Names);
        Assert.NotNull(fw);
        Assert.Equal(new[] { "bastion-1", "tag bastion" }, fw.Rules[0].Others);
        Assert.Equal(new[] { "load balancer 4de7ac8b-495b-4884-9a69-1050c6793cd6" }, fw.Rules[1].Others);
        Assert.Equal(new[] { "web-1", "droplet 303", "tag prod" }, fw.AppliedTo);
        Assert.Equal("2 in · 1 out", fw.RulesText);

        var badId = Firewall();
        badId["id"] = "../droplets";
        Assert.Null(DoFirewall.From(badId, Names));
    }

    // ---------------------------------------------------------------- firewall rules changed elsewhere

    [Fact]
    public void A_rule_removed_elsewhere_doesnt_come_back_with_an_unrelated_change()
    {
        // loaded: SSH from anywhere and HTTP; a colleague then removes SSH in the control panel
        var ssh = In("22", "0.0.0.0/0");
        var http = In("80", "0.0.0.0/0");
        var loaded = new[] { ssh, http };
        var current = new[] { http };
        // the user, unaware, adds HTTPS to the draft made on what was loaded
        var https = In("443", "0.0.0.0/0");
        var draft = new[] { ssh, http, https };

        var rebase = DigitalOceanViewModel.RebaseRules(loaded, draft, current);
        Assert.True(rebase.Changed);   // nothing may be written before a new review
        Assert.DoesNotContain(rebase.Draft, r => r.SameAs(ssh));
        Assert.Contains(rebase.Draft, r => r.SameAs(https));
        Assert.Contains(rebase.Draft, r => r.SameAs(http));
        // the new review against what DigitalOcean has: only the user's own change
        var change = Assert.Single(DigitalOceanViewModel.Diff(current, rebase.Draft));
        Assert.True(change.IsAdd);
        Assert.Contains("443", change.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Rules_unchanged_elsewhere_keep_the_draft_as_it_is()
    {
        var a = In("22", "198.51.100.7/32");
        var b = In("80", "0.0.0.0/0");
        var c = In("443", "0.0.0.0/0");
        var rebase = DigitalOceanViewModel.RebaseRules(new[] { a, b }, new[] { a, c }, new[] { b, a });   // same rules, another order
        Assert.False(rebase.Changed);
        Assert.Equal(2, rebase.Draft.Count);
        Assert.Same(c, rebase.Draft[1]);
    }

    [Fact]
    public void Edits_are_put_on_the_current_rules_one_by_one()
    {
        var ssh = In("22", "198.51.100.7/32");
        var http = In("80", "0.0.0.0/0");
        var dns = DoRule.New("out", "udp", "53", new[] { "0.0.0.0/0" });
        var mail = In("25", "0.0.0.0/0");               // added elsewhere meanwhile
        var loaded = new[] { ssh, http, dns };
        var current = new[] { ssh, http, mail };        // DNS was removed elsewhere too

        // the user moved SSH to another address (a change = remove + add) and removed DNS as well
        var sshNew = In("22", "198.51.100.8/32");
        var draft = new[] { sshNew, http };

        var rebase = DigitalOceanViewModel.RebaseRules(loaded, draft, current);
        Assert.True(rebase.Changed);
        Assert.Equal(3, rebase.Draft.Count);
        Assert.Contains(rebase.Draft, r => r.SameAs(sshNew));
        Assert.Contains(rebase.Draft, r => r.SameAs(mail));   // the colleague's rule stays
        Assert.DoesNotContain(rebase.Draft, r => r.SameAs(ssh));
        Assert.DoesNotContain(rebase.Draft, r => r.SameAs(dns));
        // a rule both added appears once
        var both = DigitalOceanViewModel.RebaseRules(new[] { http }, new[] { http, mail }, new[] { http, mail, dns });
        Assert.Single(both.Draft, r => r.SameAs(mail));
    }

    [Fact]
    public void Rules_are_compared_as_a_set()
    {
        var a = In("22", "198.51.100.7/32");
        var b = In("80", "0.0.0.0/0");
        Assert.True(DigitalOceanViewModel.SameRules(new[] { a, b }, new[] { b, a }));
        Assert.False(DigitalOceanViewModel.SameRules(new[] { a, b }, new[] { a, a }));
        Assert.False(DigitalOceanViewModel.SameRules(new[] { a }, new[] { a, b }));
        Assert.False(DigitalOceanViewModel.SameRules(new[] { a }, new[] { In("22", "198.51.100.8/32") }));
        // a rule that only moved isn't a change
        Assert.Empty(DigitalOceanViewModel.Diff(new[] { a, b }, new[] { b, a }));
    }

    [Fact]
    public void A_changed_rule_is_reviewed_as_removed_and_added()
    {
        var http = In("80", "0.0.0.0/0");
        var changes = DigitalOceanViewModel.Diff(new[] { http }, new[] { http.With("in", "tcp", "8080", null) });
        Assert.Equal(2, changes.Count);
        Assert.True(changes[0].IsRemove);
        Assert.Equal("In TCP 80 from any IPv4", changes[0].Text);
        Assert.True(changes[1].IsAdd);
        Assert.Equal("In TCP 8080 from any IPv4", changes[1].Text);
    }

    // ---------------------------------------------------------------- record bodies

    private static string? Body(DoRecord? old, string type, string data, string priority = "", string port = "", string weight = "",
                                string flags = "", string tag = "", string ttl = "3600")
        => DigitalOceanViewModel.BuildRecordBody(old, type, data, priority, port, weight, flags, tag, ttl, out _)?.ToJsonString();

    private static string Error(DoRecord? old, string type, string data, string priority = "", string port = "", string weight = "",
                                string flags = "", string tag = "", string ttl = "3600")
    {
        Assert.Null(DigitalOceanViewModel.BuildRecordBody(old, type, data, priority, port, weight, flags, tag, ttl, out string error));
        return error;
    }

    private static readonly DoRecord Mx = new() { Id = 11, Type = "MX", Name = "@", Data = "mail.example.com.", Priority = 10, Ttl = 1800 };

    [Fact]
    public void A_new_record_gets_the_fields_of_its_type()
    {
        Assert.Equal("{\"type\":\"A\",\"data\":\"203.0.113.7\",\"ttl\":3600}", Body(null, "A", "203.0.113.7"));
        Assert.Equal("{\"type\":\"MX\",\"data\":\"mail.example.com.\",\"priority\":10,\"ttl\":1800}",
                     Body(null, "MX", "mail.example.com", priority: "10", ttl: "1800"));
        Assert.Equal("{\"type\":\"SRV\",\"data\":\"sip.example.com.\",\"priority\":10,\"weight\":5,\"port\":5060,\"ttl\":3600}",
                     Body(null, "SRV", "sip.example.com", priority: "10", port: "5060", weight: "5"));
        Assert.Equal("{\"type\":\"CAA\",\"data\":\"letsencrypt.org\",\"flags\":0,\"tag\":\"issue\",\"ttl\":3600}",
                     Body(null, "CAA", "letsencrypt.org", flags: "0", tag: "issue"));
        // the text itself, without the quotes around it
        Assert.Equal("{\"type\":\"TXT\",\"data\":\"v=spf1 -all\",\"ttl\":3600}", Body(null, "TXT", "\"v=spf1 -all\""));
    }

    [Fact]
    public void An_edit_sends_only_what_changed()
    {
        Assert.Equal("{\"type\":\"MX\"}", Body(Mx, "MX", "mail.example.com.", priority: "10", ttl: "1800"));
        Assert.Equal("{\"type\":\"MX\"}", Body(Mx, "MX", "mail.example.com", priority: "10", ttl: "1800"));   // the same host
        Assert.Equal("{\"type\":\"MX\",\"priority\":20}", Body(Mx, "MX", "mail.example.com.", priority: "20", ttl: "1800"));
        Assert.Equal("{\"type\":\"MX\",\"ttl\":3600}", Body(Mx, "MX", "mail.example.com.", priority: "10", ttl: "3600"));
        Assert.Equal("A record keeps its type: add a new record for another type.", Error(Mx, "A", "203.0.113.7"));

        // a value left as it was isn't checked again (DigitalOcean took it once)
        var legacy = new DoRecord { Id = 12, Type = "CNAME", Name = "www", Data = "legacy-host", Ttl = 1800 };
        Assert.Equal("{\"type\":\"CNAME\",\"ttl\":600}", Body(legacy, "CNAME", "legacy-host", ttl: "600"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("29")]
    [InlineData("abc")]
    [InlineData("-5")]
    public void A_new_record_needs_a_ttl_of_30_seconds_or_more(string ttl)
        => Assert.Equal("The TTL is a number of seconds, 30 or more.", Error(null, "A", "203.0.113.7", ttl: ttl));

    [Fact]
    public void A_ttl_may_stay_empty_only_where_digitalocean_had_none()
    {
        Assert.NotNull(Body(null, "A", "203.0.113.7", ttl: "30"));
        Assert.Equal("{\"type\":\"A\",\"data\":\"203.0.113.7\",\"ttl\":60}", Body(null, "A", "203.0.113.7", ttl: " 60 "));
        var noTtl = new DoRecord { Id = 13, Type = "A", Name = "www", Data = "203.0.113.7", Ttl = null };
        Assert.Equal("{\"type\":\"A\"}", Body(noTtl, "A", "203.0.113.7", ttl: ""));
        Assert.Equal("The TTL is a number of seconds, 30 or more.", Error(Mx, "MX", "mail.example.com.", priority: "10", ttl: ""));
    }

    [Fact]
    public void Each_field_is_checked()
    {
        Assert.Equal("The priority is a whole number from 0 to 65535.", Error(null, "MX", "mail.example.com", priority: "65536"));
        Assert.Equal("The weight is a whole number from 0 to 65535.", Error(null, "SRV", "sip.example.com", priority: "10", port: "5060", weight: "-1"));
        Assert.Equal("The port is a whole number from 0 to 65535.", Error(null, "SRV", "sip.example.com", priority: "10", port: "x", weight: "5"));
        Assert.Equal("The flags are a whole number from 0 to 255.", Error(null, "CAA", "letsencrypt.org", flags: "256", tag: "issue"));
        Assert.Equal("Choose a tag: issue, issuewild or iodef.", Error(null, "CAA", "letsencrypt.org", flags: "0", tag: "issuemail"));
        Assert.Equal("Choose a record type.", Error(null, "SOA", "ns1.example.net"));
        Assert.Equal("Choose a record type.", Error(null, "SPF", "v=spf1 -all"));
    }

    // ---------------------------------------------------------------- values and host names

    [Theory]
    [InlineData("A", "203.0.113.7", "203.0.113.7")]
    [InlineData("A", "010.0.0.1", null)]          // octal to some parsers
    [InlineData("A", "203.0.113", null)]          // 203.0.0.113 to some parsers
    [InlineData("A", "2001:db8::1", null)]
    [InlineData("AAAA", "2001:DB8:0::1", "2001:db8::1")]
    [InlineData("AAAA", "203.0.113.7", null)]
    [InlineData("AAAA", "fe80::1%eth0", null)]
    [InlineData("AAAA", "2001:db8::/64", null)]
    [InlineData("CNAME", "Host.Example.com.", "host.example.com.")]
    [InlineData("CNAME", "@", "@")]
    [InlineData("CNAME", "www", null)]
    [InlineData("NS", "@", null)]
    [InlineData("NS", "ns1.example.net", "ns1.example.net.")]
    [InlineData("TXT", "\"hello world\"", "hello world")]
    [InlineData("TXT", "say \"hi\"", "say \"hi\"")]
    [InlineData("TXT", "\"a\" \"b\"", "\"a\" \"b\"")]
    [InlineData("TXT", "\"\"", null)]
    [InlineData("TXT", "a\tb", null)]
    [InlineData("SOA", "ns1.example.net", null)]
    public void Values_are_checked_for_their_type(string type, string typed, string? expected)
        => Assert.Equal(expected, DigitalOceanViewModel.CanonData(type, typed, out _));

    [Fact]
    public void A_bad_value_says_why()
    {
        Assert.Null(DigitalOceanViewModel.CanonData("TXT", "\"\"", out string empty));
        Assert.Equal("Enter the value.", empty);
        Assert.Null(DigitalOceanViewModel.CanonData("TXT", "a\tb", out string tab));
        Assert.Equal("A value is one line, without tabs or other control characters.", tab);
        Assert.Null(DigitalOceanViewModel.CanonData("SOA", "ns1.example.net", out string soa));
        Assert.Equal("Choose a record type.", soa);
        Assert.Null(DigitalOceanViewModel.CanonData("A", "2001:db8::1", out string family));
        Assert.Equal("\"2001:db8::1\" isn't an IPv4 address.", family);

        Assert.NotNull(DigitalOceanViewModel.CanonData("TXT", new string('a', DoRecord.MaxDataLength), out _));
        Assert.Null(DigitalOceanViewModel.CanonData("TXT", new string('a', DoRecord.MaxDataLength + 1), out string tooLong));
        Assert.Equal("A value is at most 4096 characters.", tooLong);
    }

    [Theory]
    [InlineData("@", true, "@")]
    [InlineData("mail.example.com.", true, "mail.example.com.")]
    [InlineData("MAIL.Example.COM", true, "mail.example.com.")]
    [InlineData("_sip._tcp.example.com", true, "_sip._tcp.example.com.")]
    [InlineData("xn--bcher-kva.de", true, "xn--bcher-kva.de.")]
    [InlineData("www", true, null)]
    [InlineData("a..b", true, null)]
    [InlineData("a/b.example.com", true, null)]
    [InlineData("@", false, null)]
    public void Host_names_are_full_lower_case_names(string typed, bool allowAt, string? expected)
        => Assert.Equal(expected, DigitalOceanViewModel.NormalizeHost(typed, allowAt, out _));

    [Fact]
    public void A_host_name_that_isnt_one_says_why()
    {
        DigitalOceanViewModel.NormalizeHost("www", true, out string single);
        Assert.Equal("Enter the full host name, like mail.example.com (or @ for the domain itself).", single);
        DigitalOceanViewModel.NormalizeHost("@", false, out string at);
        Assert.Equal("Enter the full host name, like ns1.example.net.", at);
        // non-ASCII letters, the Kelvin sign too (it lower-cases to an ASCII k)
        Assert.Null(DigitalOceanViewModel.NormalizeHost("bücher.de", true, out string idn));
        Assert.Equal("Write a host name with non-ASCII letters in its punycode form (xn--…).", idn);
        Assert.Null(DigitalOceanViewModel.NormalizeHost("\u212Aelvin.example.com", true, out string kelvin));
        Assert.Equal(idn, kelvin);

        Assert.NotNull(DigitalOceanViewModel.NormalizeHost(new string('a', 63) + ".example.com", true, out _));
        Assert.Null(DigitalOceanViewModel.NormalizeHost(new string('a', 64) + ".example.com", true, out _));
    }

    // ---------------------------------------------------------------- the zone file, lists

    [Fact]
    public void A_zone_file_is_shown_with_plain_line_ends_and_cut_when_long()
    {
        Assert.Equal("a\nb\nc d\te", DigitalOceanViewModel.CleanZoneFile("a\r\nb\rc\u0000d\te"));
        Assert.Equal("", DigitalOceanViewModel.CleanZoneFile(null));
        Assert.Equal("$ORIGIN example.com.\n", DigitalOceanViewModel.ShownZoneFile("$ORIGIN example.com.\n"));

        const string Note = "\n… (the rest isn't shown here: Copy takes the whole file)";
        string lines = string.Concat(Enumerable.Repeat(new string('x', 99) + "\n", 2000));
        Assert.Equal(string.Join("\n", Enumerable.Repeat(new string('x', 99), 1000)) + Note, DigitalOceanViewModel.ShownZoneFile(lines));

        // one long line: cut at the limit, never between the halves of a character
        int max = DigitalOceanViewModel.MaxZoneFileShown;
        string wide = new string('a', max - 1) + "\uD83D\uDE00" + "bbb";   // an emoji: two UTF-16 halves
        Assert.Equal(new string('a', max - 1) + Note, DigitalOceanViewModel.ShownZoneFile(wide));
    }

    [Fact]
    public void A_repeated_id_keeps_the_last_item_read()
    {
        var items = new[] { ("a", "1"), ("b", "2"), ("a", "3") };
        Assert.Equal(new[] { "3", "2" }, DigitalOceanViewModel.LastById(items, t => t.Item1).Select(t => t.Item2).ToArray());
    }
}
