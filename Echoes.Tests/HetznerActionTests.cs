using System.Text.Json.Nodes;
using Echoes.Helpers;
using Echoes.ViewModels;

namespace Echoes.Tests;

/// <summary>
/// The server and floating-IP actions without their screens: the checks on what a name or an id may be before it goes
/// into a URL or a request body, what a floating IP and a server are read as, and the action names the menus pass.
/// </summary>
public sealed class HetznerActionTests
{
    // ---------------------------------------------------------------- paths

    [Fact]
    public void Floating_ip_paths_hold_only_checked_ids()
    {
        Assert.Equal("/floating_ips/7", HetznerApi.FloatingIpPath(7));
        Assert.Equal("/floating_ips/actions/9", HetznerApi.ActionPath("floating_ips", 9));
        Assert.Throws<ArgumentException>(() => HetznerApi.FloatingIpPath(0));
        Assert.Throws<ArgumentException>(() => HetznerApi.FloatingIpPath(-3));
        Assert.Throws<ArgumentException>(() => HetznerApi.FloatingIpPath(9007199254740992));
        Assert.Throws<ArgumentException>(() => HetznerApi.ActionPath("floating_ips", 0));
    }

    // ---------------------------------------------------------------- names in a request body

    [Theory]
    [InlineData("cx22", true)]
    [InlineData("ubuntu-24.04", true)]
    [InlineData("fsn1", true)]
    [InlineData("virtio_win", true)]
    [InlineData("", false)]
    [InlineData("cx 22", false)]
    [InlineData("../servers", false)]
    [InlineData("cx22\"", false)]
    [InlineData("cx22\u0000", false)]
    public void Hetzners_own_names_are_checked(string name, bool ok) => Assert.Equal(ok, HetznerApi.IsResourceName(name));

    [Fact]
    public void An_overlong_name_is_refused()
    {
        Assert.False(HetznerApi.IsResourceName(new string('a', 65)));
        Assert.True(HetznerApi.IsResourceName(new string('a', 64)));
        Assert.False(HetznerApi.IsServerName(new string('a', 64)));           // one label, over 63
        Assert.True(HetznerApi.IsServerName(new string('a', 63)));
    }

    [Theory]
    [InlineData("web-1", true)]
    [InlineData("a.b.c", true)]
    [InlineData("Web1", true)]
    [InlineData("", false)]
    [InlineData("-web", false)]
    [InlineData("web-", false)]
    [InlineData("a..b", false)]
    [InlineData("web_1", false)]
    [InlineData("web 1", false)]
    [InlineData("bücher", false)]
    [InlineData("a.-b", false)]
    public void Server_names_are_checked(string name, bool ok) => Assert.Equal(ok, HetznerApi.IsServerName(name));

    [Theory]
    [InlineData("mail.example.com", true)]
    [InlineData("example.com", true)]
    [InlineData("localhost", false)]          // a PTR points at a name under a domain
    [InlineData("mail.example.com.", false)]
    [InlineData("", false)]
    [InlineData("mail..com", false)]
    public void Reverse_dns_names_are_checked(string name, bool ok) => Assert.Equal(ok, HetznerApi.IsPtrName(name));

    // ---------------------------------------------------------------- what a floating IP is read as

    [Fact]
    public void A_floating_ip_is_read_with_its_server_and_reverse_dns()
    {
        var f = HzFloatingIp.From(JsonNode.Parse("""
            {"id":42,"name":"failover","description":"web front","type":"ipv4","ip":"203.0.113.4","server":77,
             "home_location":{"name":"fsn1","city":"Falkenstein","country":"DE"},"blocked":false,
             "protection":{"delete":true},"dns_ptr":[{"ip":"203.0.113.4","dns_ptr":"mail.example.com"}],
             "labels":{"role":"web"},"created":"2026-01-02T03:04:05+00:00"}
            """));
        Assert.NotNull(f);
        Assert.Equal("failover", f!.Name);
        Assert.Equal("failover", f.DisplayName);
        Assert.Equal("203.0.113.4", f.Ip);
        Assert.Equal("203.0.113.4", f.FirstAddress);
        Assert.Equal("IPv4", f.TypeText);
        Assert.Equal(77, f.ServerId);
        Assert.True(f.IsAssigned);
        Assert.True(f.ProtectDelete);
        Assert.False(f.Blocked);
        Assert.Equal("Falkenstein, DE", f.HomeLocation);   // the city and the country, as the server list shows it
        Assert.Equal("fsn1", f.HomeLocationCode);
        Assert.Equal("IPv4 · Falkenstein, DE", f.MetaText);
        var ptr = Assert.Single(f.Ptrs);
        Assert.Equal("203.0.113.4 → mail.example.com", ptr.Text);
        Assert.Equal("role=web", Assert.Single(f.Labels));

        // the server name arrives with the server list, which may load after it
        Assert.Equal("server 77", f.AssignedText);
        f.ServerName = "web-1";
        Assert.Equal("web-1", f.AssignedText);
    }

    [Fact]
    public void A_parked_address_says_so_and_an_ipv6_one_names_its_first_address()
    {
        var f = HzFloatingIp.From(JsonNode.Parse("""
            {"id":43,"type":"ipv6","ip":"2001:db8:1::/64","server":null,"protection":{"delete":false}}
            """));
        Assert.NotNull(f);
        Assert.False(f!.IsAssigned);
        Assert.Equal("not assigned", f.AssignedText);
        Assert.True(f.IsIpv6);
        Assert.Equal("IPv6", f.MetaText);                   // no home location in the answer
        Assert.Equal("2001:db8:1::/64", f.DisplayName);     // unnamed: the address stands in
        Assert.Equal("2001:db8:1::1", f.FirstAddress);      // the /64's ::1, where a PTR goes by default
    }

    [Fact]
    public void A_floating_ip_answer_is_clipped_and_an_impossible_one_refused()
    {
        var f = HzFloatingIp.From(JsonNode.Parse("{\"id\":44,\"type\":\"ipv4\",\"ip\":\"203.0.113.5\",\"name\":\""
                                                 + new string('x', 400) + "\\u001b[31m\"}"));
        Assert.NotNull(f);
        Assert.True(f!.Name.Length <= 81);
        Assert.DoesNotContain('\u001b', f.Name);

        Assert.Null(HzFloatingIp.From(JsonNode.Parse("{\"id\":0,\"type\":\"ipv4\",\"ip\":\"203.0.113.6\"}")));
        Assert.Null(HzFloatingIp.From(JsonNode.Parse("{\"id\":45,\"type\":\"ipv5\",\"ip\":\"203.0.113.6\"}")));
        Assert.Null(HzFloatingIp.From(JsonNode.Parse("[]")));
    }

    // ---------------------------------------------------------------- what the new server fields are read as

    [Fact]
    public void A_server_is_read_with_the_fields_the_actions_need()
    {
        var s = HzServer.From(JsonNode.Parse("""
            {"id":5,"name":"web-1","status":"off","backup_window":"22-02",
             "server_type":{"name":"cax11","cores":2,"memory":4,"disk":40,"architecture":"arm"},
             "iso":{"name":"virtio-win.iso","description":"virtio-win 0.1.2"},
             "public_net":{"ipv4":{"ip":"203.0.113.9","dns_ptr":"web-1.example.com"},
                           "ipv6":{"ip":"2001:db8:2::/64","dns_ptr":[{"ip":"2001:db8:2::1","dns_ptr":"v6.example.com"}]}}}
            """));
        Assert.NotNull(s);
        Assert.Equal("cax11", s!.TypeKey);
        Assert.Equal("arm", s.Architecture);
        Assert.True(s.IsArm);
        Assert.Equal("22-02", s.BackupWindow);
        Assert.True(s.HasBackups);
        Assert.Equal("virtio-win 0.1.2", s.Iso);            // the description reads better than the file name
        Assert.True(s.HasIso);
        Assert.Equal("203.0.113.9", s.HostAddress);
        var ptr = Assert.Single(s.Ipv6Ptrs);
        Assert.Equal("2001:db8:2::1 → v6.example.com", ptr.Text);
        Assert.Equal("2001:db8:2::1", s.Ipv6Host);
    }

    [Fact]
    public void A_server_without_backups_or_an_iso_says_so_and_falls_back_to_its_ipv6()
    {
        var s = HzServer.From(JsonNode.Parse("""
            {"id":6,"name":"v6-only","status":"running","backup_window":null,"iso":null,
             "server_type":{"name":"cx22","architecture":"x86"},
             "public_net":{"ipv4":null,"ipv6":{"ip":"2001:db8:3::/64"}}}
            """));
        Assert.NotNull(s);
        Assert.False(s!.HasBackups);
        Assert.False(s.HasIso);
        Assert.False(s.IsArm);
        Assert.Equal(string.Empty, s.Ipv4);
        Assert.Equal("2001:db8:3::1", s.HostAddress);       // other tools get the /64's ::1
        Assert.True(s.HasHost);
    }

    // ---------------------------------------------------------------- the action names the menus pass

    [Theory]
    [InlineData("Rescale", HzActKind.Rescale)]
    [InlineData("Rescue", HzActKind.Rescue)]
    [InlineData("Password", HzActKind.Password)]
    [InlineData("Rename", HzActKind.Rename)]
    [InlineData("Ptr", HzActKind.Ptr)]
    [InlineData("Protect", HzActKind.Protect)]
    [InlineData("Backups", HzActKind.Backups)]
    [InlineData("Iso", HzActKind.Iso)]
    [InlineData("Snapshot", HzActKind.Snapshot)]
    [InlineData("Rebuild", HzActKind.Rebuild)]
    [InlineData("Delete", HzActKind.Delete)]
    [InlineData("FipCreate", HzActKind.FipCreate)]
    [InlineData("FipAssign", HzActKind.FipAssign)]
    [InlineData("FipEdit", HzActKind.FipEdit)]
    [InlineData("FipPtr", HzActKind.FipPtr)]
    [InlineData("FipProtect", HzActKind.FipProtect)]
    [InlineData("FipDelete", HzActKind.FipDelete)]
    [InlineData("rescale", HzActKind.None)]
    [InlineData("", HzActKind.None)]
    [InlineData(null, HzActKind.None)]
    public void Action_names_from_the_menus_are_mapped(string? name, HzActKind expected)
        => Assert.Equal(expected, HetznerViewModel.ParseAct(name));

    [Fact]
    public void A_servers_actions_and_an_addresss_are_told_apart()
    {
        foreach (var kind in new[] { HzActKind.Rescale, HzActKind.Password, HzActKind.Iso, HzActKind.Delete })
            Assert.True(HetznerViewModel.IsServerAct(kind));
        foreach (var kind in new[] { HzActKind.None, HzActKind.FipCreate, HzActKind.FipAssign, HzActKind.FipDelete })
            Assert.False(HetznerViewModel.IsServerAct(kind));
    }
}
