using Echoes.Helpers;
using Echoes.Views.Controls;

namespace Echoes.Tests;

/// <summary>The launcher's own two lists: the tools pinned over the cards, and the ones opened last.</summary>
public class LauncherPrefsTests
{
    private static List<string> Read(string? saved, int cap = LauncherPrefs.RecentCap)
        => LauncherPrefs.Read(saved, cap, tag => tag.StartsWith("ok", StringComparison.Ordinal));

    [Fact]
    public void A_saved_list_comes_back_in_order()
    {
        Assert.Equal(new[] { "ok-a", "ok-b", "ok-c" }, Read("ok-a|ok-b|ok-c"));
        Assert.Empty(Read(null));
        Assert.Empty(Read(string.Empty));
        Assert.Empty(Read("||"));
    }

    [Fact]
    public void Tools_the_catalog_doesnt_know_any_more_are_dropped()
    {
        Assert.Equal(new[] { "ok-a", "ok-b" }, Read("ok-a|gone|ok-b"));
    }

    [Fact]
    public void A_tool_saved_twice_is_read_once_and_the_cap_holds()
    {
        Assert.Equal(new[] { "ok-a", "ok-b" }, Read("ok-a|ok-a|ok-b"));
        Assert.Equal(new[] { "ok-a", "ok-b" }, Read("ok-a|ok-b|ok-c|ok-d", cap: 2));
    }

    [Fact]
    public void What_is_read_is_what_was_written()
    {
        var tags = ToolCatalog.All.Take(3).Select(tool => tool.Tag).ToList();
        string saved = LauncherPrefs.Write(tags);
        Assert.Equal(tags, LauncherPrefs.Read(saved, LauncherPrefs.PinCap, tag => ToolCatalog.Find(tag) is not null));
        Assert.Equal("a|b", LauncherPrefs.Write(new[] { "a", "b" }));
        Assert.Equal(string.Empty, LauncherPrefs.Write(Array.Empty<string>()));
    }

    [Fact]
    public void An_opened_tool_goes_to_the_front()
    {
        Assert.Equal(new[] { "a" }, LauncherPrefs.Touch(Array.Empty<string>(), "a"));
        Assert.Equal(new[] { "b", "a" }, LauncherPrefs.Touch(new[] { "a" }, "b"));
    }

    [Fact]
    public void Opening_one_that_is_in_the_list_moves_it_up_rather_than_repeating_it()
    {
        Assert.Equal(new[] { "c", "a", "b" }, LauncherPrefs.Touch(new[] { "a", "b", "c" }, "c"));
        Assert.Equal(new[] { "a", "b" }, LauncherPrefs.Touch(new[] { "a", "b" }, "a"));
    }

    [Fact]
    public void The_oldest_falls_off_a_full_recent_list()
    {
        var full = new[] { "f", "e", "d", "c", "b", "a" };   // RecentCap is 6
        Assert.Equal(LauncherPrefs.RecentCap, full.Length);
        Assert.Equal(new[] { "g", "f", "e", "d", "c", "b" }, LauncherPrefs.Touch(full, "g"));
    }

    [Fact]
    public void Pinning_adds_at_the_end_and_pinning_again_takes_it_out()
    {
        var one = LauncherPrefs.TogglePin(Array.Empty<string>(), "a", out bool added);
        Assert.True(added);
        Assert.Equal(new[] { "a" }, one);

        var two = LauncherPrefs.TogglePin(one, "b", out added);
        Assert.True(added);
        Assert.Equal(new[] { "a", "b" }, two);

        var back = LauncherPrefs.TogglePin(two, "a", out added);
        Assert.False(added);
        Assert.Equal(new[] { "b" }, back);
    }

    [Fact]
    public void A_full_pinned_row_takes_no_more_but_still_lets_one_go()
    {
        var full = Enumerable.Range(0, LauncherPrefs.PinCap).Select(i => "t" + i).ToList();
        var same = LauncherPrefs.TogglePin(full, "more", out bool added);
        Assert.False(added);
        Assert.Equal(full, same);

        var fewer = LauncherPrefs.TogglePin(full, "t0", out added);
        Assert.False(added);
        Assert.Equal(LauncherPrefs.PinCap - 1, fewer.Count);
        Assert.DoesNotContain("t0", fewer);
    }

    // The launcher's badge classes (hueBlue … hueIndigo in MainView.axaml) and the tab colors are the same twelve: a new
    // one in the catalog without its brushes and styles would leave a card, and a tab, in the fallback blue.
    [Fact]
    public void Every_tool_has_one_of_the_colors_the_styles_know()
    {
        string[] hues = { "Blue", "Sky", "Cyan", "Teal", "Green", "Lime", "Amber", "Orange", "Red", "Pink", "Purple", "Indigo" };
        foreach (var tool in ToolCatalog.All)
            Assert.Contains(ToolCatalog.Hue(tool.Tag), hues);
    }
}
