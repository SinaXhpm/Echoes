using Avalonia.Input;
using Echoes.Views.Controls;

namespace Echoes.Tests;

/// <summary>The launcher's menu: where each tool stands in its columns, and the row an arrow key goes to.</summary>
public class ToolMenuTests
{
    private static readonly (int Column, int Place)[] Places = ToolMenu.Places(ToolCatalog.All);

    private static int Row(string tag) => ToolCatalog.All.ToList().FindIndex(tool => tool.Tag == tag);

    // the tool an arrow key goes to; with tags given, only those answer what is in the box
    private static string Step(string from, Key way, params string[] answering)
    {
        var answers = ToolCatalog.All.Select(tool => answering.Length == 0 || answering.Contains(tool.Tag)).ToList();
        return ToolCatalog.All[ToolMenu.Step(Places, answers, Row(from), way)].Tag;
    }

    [Fact]
    public void A_group_has_a_column_and_the_last_one_takes_the_groups_that_are_left()
    {
        var columns = ToolCatalog.All.Select((tool, i) => (tool.Group, Places[i].Column)).Distinct().ToList();
        Assert.Equal(new[] { ("Diagnose", 0), ("Web & API", 1), ("Serve & Connect", 2), ("Workspace", 2) }, columns);
    }

    [Fact]
    public void No_two_tools_share_a_place_and_a_heading_takes_one_too()
    {
        Assert.Equal(Places.Length, Places.Distinct().Count());
        Assert.Equal((0, 1), Places[Row("PING")]);          // under its heading
        Assert.Equal((1, 1), Places[Row("CURL")]);
        Assert.Equal((2, 4), Places[Row("PROXY")]);
        Assert.Equal((2, 6), Places[Row("STRING LAB")]);    // the Workspace heading is between the two
    }

    [Fact]
    public void Down_and_up_walk_every_tool_and_go_round()
    {
        Assert.Equal("DOCTOR", Step("PING", Key.Down));
        Assert.Equal("CURL", Step("SPEED TEST", Key.Down));   // the foot of a column, then the head of the next
        Assert.Equal("SPEED TEST", Step("CURL", Key.Up));
        Assert.Equal("PING", Step("DATA", Key.Down));
        Assert.Equal("DATA", Step("PING", Key.Up));
    }

    [Fact]
    public void Down_and_up_pass_over_the_tools_that_dont_answer()
    {
        Assert.Equal("TLS", Step("PING", Key.Down, "PING", "TLS", "SSH"));
        Assert.Equal("SSH", Step("PING", Key.Up, "PING", "TLS", "SSH"));
        Assert.Equal("PING", Step("PING", Key.Down, "PING"));   // the only one
        // from one that doesn't answer (the pointer chose it) to the next that does
        Assert.Equal("SSH", Step("CLOUDFLARE", Key.Down, "PING", "SSH"));
    }

    [Fact]
    public void Left_and_right_go_across_to_the_one_most_in_line()
    {
        Assert.Equal("CURL", Step("PING", Key.Right));
        Assert.Equal("SSH", Step("CURL", Key.Right));
        Assert.Equal("CURL", Step("SSH", Key.Left));
        Assert.Equal("TELEGRAM BOT", Step("SPEED TEST", Key.Right));   // a shorter column: its last
        Assert.Equal("NETWORK", Step("NOTES", Key.Left, "NETWORK", "PING"));   // no answer in the column beside: the one past it
        // the edges
        Assert.Equal("PING", Step("PING", Key.Left));
        Assert.Equal("SSH", Step("SSH", Key.Right));
    }

    [Fact]
    public void With_no_row_chosen_there_is_nowhere_to_go()
    {
        var none = new bool[Places.Length];
        Assert.Equal(-1, ToolMenu.Step(Places, none, -1, Key.Down));
        Assert.Equal(-1, ToolMenu.Step(Places, none, -1, Key.Right));
    }

    // the tool the launcher chooses for what was typed: the best match, the first of equals
    private static ToolInfo Best(string typed)
    {
        var words = typed.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return ToolCatalog.All.MaxBy(tool => ToolCatalog.Match(tool, words))!;
    }

    [Fact]
    public void The_name_of_a_tool_you_know_finds_the_one_that_stands_in_for_it()
    {
        Assert.Equal("DNS", Best("dig").Tag);             // not DigitalOcean, which starts with it
        Assert.Equal("DIGITALOCEAN", Best("digi").Tag);
        Assert.Equal("SCANNER", Best("nmap").Tag);
        foreach (var tool in ToolCatalog.All)
            foreach (string name in (tool.SimilarTo ?? string.Empty).Split(", ", StringSplitOptions.RemoveEmptyEntries))
            {
                if (Target.Read(name).Kind != TargetKind.Words) continue;   // "fast.com" is a host to work on
                var found = Best(name);
                Assert.True(found.SimilarTo?.Split(", ").Contains(name) == true, $"{name} found {found.Title}");
            }
    }

    [Fact]
    public void A_tools_own_name_finds_it()
    {
        foreach (var tool in ToolCatalog.All)
        {
            Assert.Equal(tool.Tag, Best(tool.Title).Tag);
            Assert.Equal(tool.Tag, Best(tool.Header).Tag);
        }
    }

    // A row is about 200 wide: what a tool would do with an address stands after its name, and neither may be cut.
    [Fact]
    public void What_a_tool_would_do_is_short_enough_to_stand_beside_its_name()
    {
        foreach (string typed in new[] { "example.com", "1.1.1.1", "https://example.com/x", "10.0.0.0/8" })
        {
            var target = Target.Read(typed);
            foreach (var tool in ToolCatalog.All)
                if (target.Verb(tool.Tag) is { } verb)
                    Assert.True(tool.Title.Length + verb.Length <= 25, $"{tool.Title}: {verb}");
        }
    }
}
