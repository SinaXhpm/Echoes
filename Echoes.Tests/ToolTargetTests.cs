using Echoes.Views.Controls;

namespace Echoes.Tests;

/// <summary>What the launcher's box makes of what was typed, and what each tile is told to do with it.</summary>
public class ToolTargetTests
{
    private static Target Read(string typed) => Target.Read(typed);

    [Fact]
    public void An_empty_box_is_no_target_at_all()
    {
        Assert.Equal(TargetKind.None, Read(string.Empty).Kind);
        Assert.Equal(TargetKind.None, Read("   ").Kind);
        Assert.Equal(TargetKind.None, Target.Read(null).Kind);
        Assert.Equal(Target.None, Read(string.Empty));
    }

    [Fact]
    public void Anything_with_a_space_in_it_is_a_search()
    {
        Assert.Equal(TargetKind.Words, Read("scan ports").Kind);
        Assert.Equal(TargetKind.Words, Read("example.com and more").Kind);
        Assert.False(Read("scan ports").IsAddress);
    }

    [Fact]
    public void A_word_that_is_not_a_name_is_a_search_too()
    {
        Assert.Equal(TargetKind.Words, Read("scan").Kind);
        Assert.Equal(TargetKind.Words, Read("certificate").Kind);
        Assert.Equal(TargetKind.Words, Read("example.c").Kind);      // last label too short
        Assert.Equal(TargetKind.Words, Read("example.com:99999").Kind);   // no such port
    }

    [Fact]
    public void A_name_with_a_dot_is_a_host_and_so_is_this_machine()
    {
        var host = Read("example.com");
        Assert.Equal(TargetKind.Host, host.Kind);
        Assert.Equal("example.com", host.Host);
        Assert.Equal(0, host.Port);
        Assert.Equal("domain", host.Named);
        Assert.True(host.IsHost);

        Assert.Equal(TargetKind.Host, Read("mail.example.co.uk").Kind);
        Assert.Equal(TargetKind.Host, Read("localhost").Kind);
        Assert.Equal(8080, Read("localhost:8080").Port);
        Assert.Equal("localhost", Read("localhost:8080").Host);
    }

    [Fact]
    public void An_address_is_an_address_with_or_without_a_port()
    {
        var ip = Read("1.1.1.1");
        Assert.Equal(TargetKind.Ip, ip.Kind);
        Assert.Equal("1.1.1.1", ip.Host);
        Assert.Equal("IP address", ip.Named);

        var withPort = Read("1.1.1.1:853");
        Assert.Equal(TargetKind.Ip, withPort.Kind);
        Assert.Equal("1.1.1.1", withPort.Host);
        Assert.Equal(853, withPort.Port);
    }

    [Fact]
    public void A_v6_address_keeps_its_colons_and_loses_its_brackets()
    {
        var bare = Read("2606:4700::1111");
        Assert.Equal(TargetKind.Ip, bare.Kind);
        Assert.Equal("2606:4700::1111", bare.Host);
        Assert.Equal(0, bare.Port);

        var bracketed = Read("[2606:4700::1111]:443");
        Assert.Equal(TargetKind.Ip, bracketed.Kind);
        Assert.Equal("2606:4700::1111", bracketed.Host);
        Assert.Equal(443, bracketed.Port);
    }

    [Fact]
    public void A_scheme_or_a_path_makes_a_url()
    {
        var full = Read("https://api.example.com/v1/status");
        Assert.Equal(TargetKind.Url, full.Kind);
        Assert.Equal("api.example.com", full.Host);
        Assert.Equal("https://api.example.com/v1/status", full.Url);
        Assert.Equal("URL", full.Named);

        var pathOnly = Read("example.com/status");
        Assert.Equal(TargetKind.Url, pathOnly.Kind);
        Assert.Equal("example.com", pathOnly.Host);
        Assert.Equal("https://example.com/status", pathOnly.Url);

        Assert.Equal(TargetKind.Words, Read("https://").Kind);
    }

    [Fact]
    public void An_address_and_a_width_is_a_range()
    {
        var range = Read("192.168.1.0/24");
        Assert.Equal(TargetKind.Range, range.Kind);
        Assert.Equal("192.168.1.0/24", range.Text);
        Assert.Equal("range", range.Named);
        Assert.True(range.IsAddress);
        Assert.False(range.IsHost);          // one host it is not

        // only an address takes a width: 240 is none, and a name before the slash is a path either way
        Assert.Equal(TargetKind.Url, Read("192.168.1.0/240").Kind);
        Assert.Equal(TargetKind.Url, Read("example.com/24").Kind);
    }

    [Fact]
    public void Enter_opens_the_tool_the_kind_calls_for()
    {
        Assert.Equal("PING", Read("example.com").Suggests);
        Assert.Equal("PING", Read("1.1.1.1").Suggests);
        Assert.Equal("CURL", Read("https://example.com").Suggests);
        Assert.Equal("SCANNER", Read("192.168.1.0/24").Suggests);
        Assert.Null(Read("scan").Suggests);
        Assert.Null(Target.None.Suggests);
    }

    [Fact]
    public void A_host_gives_every_tool_on_the_board_something_to_do()
    {
        var host = Read("example.com");
        Assert.Equal("ping it", host.Verb("PING"));
        Assert.Equal("look up records", host.Verb("DNS"));
        Assert.Equal("scan its ports", host.Verb("SCANNER"));
        Assert.Equal("who owns it", host.Verb("IP INFO"));
        Assert.Equal("connect", host.Verb("SSH"));
        Assert.Equal("check the certificate", host.Verb("TLS"));
    }

    [Fact]
    public void A_url_leaves_out_the_tools_that_only_take_a_host()
    {
        var url = Read("https://api.example.com/v1/status");
        Assert.Equal("send a request", url.Verb("CURL"));
        Assert.Equal("scan its ports", url.Verb("SCANNER"));
        Assert.Null(url.Verb("IP INFO"));
        Assert.Null(url.Verb("SSH"));
    }

    [Fact]
    public void A_range_is_for_the_scanner_alone()
    {
        var range = Read("10.0.0.0/8");
        Assert.Equal("scan its ports", range.Verb("SCANNER"));
        foreach (var tool in ToolCatalog.All.Where(tool => tool.Tag != "SCANNER"))
            Assert.Null(range.Verb(tool.Tag));
    }

    [Fact]
    public void Words_and_an_empty_box_put_no_line_under_any_tile()
    {
        foreach (var tool in ToolCatalog.All)
        {
            Assert.Null(Read("scan").Verb(tool.Tag));
            Assert.Null(Target.None.Verb(tool.Tag));
        }
    }

    [Fact]
    public void Tools_that_take_no_target_say_so_whatever_was_typed()
    {
        foreach (string typed in new[] { "example.com", "1.1.1.1", "https://example.com/x", "10.0.0.0/8" })
        {
            var target = Read(typed);
            Assert.Null(target.Verb("NOTES"));
            Assert.Null(target.Verb("CLOUDFLARE"));
            Assert.Null(target.Verb("nonsense"));
        }
    }

    [Fact]
    public void Every_tool_a_target_offers_is_one_the_catalog_has()
    {
        foreach (string typed in new[] { "example.com", "1.1.1.1", "https://example.com/x", "10.0.0.0/8" })
        {
            var target = Read(typed);
            Assert.NotNull(ToolCatalog.Find(target.Suggests!));
            foreach (var tool in ToolCatalog.All.Where(tool => target.Verb(tool.Tag) is not null))
                Assert.NotNull(ToolCatalog.Find(tool.Tag));
        }
    }

    [Fact]
    public void Each_tool_is_handed_the_piece_it_asks_for()
    {
        var host = Read("example.com:8443");
        Assert.Equal("example.com", host.For("PING"));
        Assert.Equal("example.com:8443", host.For("SOCKET"));
        Assert.Equal("https://example.com:8443", host.For("CURL"));
        Assert.Equal("example.com:8443", host.For("TLS"));

        var plain = Read("example.com");
        Assert.Equal("https://example.com", plain.For("CURL"));
        Assert.Equal("example.com", plain.For("SOCKET"));
        Assert.Equal("example.com", plain.For("DNS"));
    }

    [Fact]
    public void A_url_is_handed_on_whole_where_the_path_matters()
    {
        var url = Read("https://api.example.com/v1/status");
        Assert.Equal("https://api.example.com/v1/status", url.For("CURL"));
        Assert.Equal("https://api.example.com/v1/status", url.For("MONITOR"));
        Assert.Equal("api.example.com", url.For("SCANNER"));   // the scanner wants the host, not the path
        Assert.Equal("api.example.com", url.For("PING"));
    }

    [Fact]
    public void A_range_is_handed_on_as_it_was_typed()
    {
        Assert.Equal("192.168.1.0/24", Read("192.168.1.0/24").For("SCANNER"));
    }
}
