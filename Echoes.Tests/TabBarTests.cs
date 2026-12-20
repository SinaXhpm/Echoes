using Echoes.Views;
using Echoes.Views.Controls;

namespace Echoes.Tests;

/// <summary>The desktop bar's tabs: where they go on its rows (TabWrap), and the names given to tabs as they are saved.</summary>
public class TabBarTests
{
    private static TabWrap.Slot[] Lay(double room, double[] natural, double min = 100, bool[]? pinned = null)
        => TabWrap.Layout(natural, natural.Select(_ => min).ToArray(), pinned ?? new bool[natural.Length], room, spacing: 2);

    [Fact]
    public void Tabs_that_fit_share_one_row_at_their_own_widths()
    {
        var slots = Lay(600, new double[] { 120, 150, 130 });
        Assert.All(slots, s => Assert.Equal(0, s.Row));
        Assert.Equal(new double[] { 0, 122, 274 }, slots.Select(s => s.X));
        Assert.Equal(new double[] { 120, 150, 130 }, slots.Select(s => s.Width));
    }

    [Fact]
    public void A_tab_that_doesnt_fit_starts_a_new_row_and_keeps_its_name_in_full()
    {
        var slots = Lay(400, new double[] { 150, 150, 150, 150, 150 });
        Assert.Equal(new[] { 0, 0, 1, 1, 2 }, slots.Select(s => s.Row));
        Assert.Equal(0, slots[2].X);
        Assert.Equal(152, slots[3].X);
        Assert.All(slots, s => Assert.Equal(150, s.Width));
    }

    [Fact]
    public void Past_three_rows_the_tabs_narrow_the_widest_first_and_stay_on_three_rows()
    {
        // 11 tabs in rows of 520: two a row at 180 (six rows), five a row at their MinWidth of 100
        var natural = Enumerable.Repeat(180.0, 10).Append(100).ToArray();
        var slots = Lay(520, natural);
        Assert.Equal(3, slots.Max(s => s.Row) + 1);
        Assert.All(slots, s => Assert.InRange(s.Width, 100, 180));
        Assert.True(slots[0].Width < 180);       // the wide ones gave way
        Assert.Equal(100, slots[^1].Width);      // the narrow one kept its width
        foreach (var row in slots.GroupBy(s => s.Row))
            Assert.True(row.Max(s => s.X + s.Width) <= 520.5);
    }

    [Fact]
    public void Below_their_MinWidth_only_when_three_rows_dont_hold_them_and_never_below_the_floor()
    {
        var natural = Enumerable.Repeat(150.0, 20).ToArray();   // 20 tabs: 3 rows of 4 at MinWidth 100 hold 12
        var slots = Lay(420, natural);
        Assert.Equal(3, slots.Max(s => s.Row) + 1);
        Assert.All(slots, s => Assert.InRange(s.Width, TabWrap.Floor, 100));
    }

    [Fact]
    public void Too_many_for_three_rows_even_at_the_floor_take_more_rows_and_none_is_hidden()
    {
        var natural = Enumerable.Repeat(150.0, 40).ToArray();
        var slots = Lay(300, natural);
        Assert.Equal(40, slots.Length);
        Assert.True(slots.Max(s => s.Row) + 1 > 3);
        Assert.All(slots, s => Assert.Equal(TabWrap.Floor, s.Width));
    }

    [Fact]
    public void On_one_row_the_tabs_narrow_down_to_their_glyph_before_a_second_row_comes()
    {
        static TabWrap.Slot[] OneRow(int count) => TabWrap.Layout(Enumerable.Repeat(150.0, count).ToArray(),
            Enumerable.Repeat(100.0, count).ToArray(), new bool[count], 600, 2, maxRows: 1, floor: TabWrap.IconFloor);
        var slots = OneRow(12);
        Assert.All(slots, s => Assert.Equal(0, s.Row));
        Assert.All(slots, s => Assert.InRange(s.Width, TabWrap.IconFloor, 100));
        Assert.True(slots[^1].X + slots[^1].Width <= 600.5);
        // more than the row holds even at the glyph: a second row rather than a tab out of sight
        var many = OneRow(20);
        Assert.All(many, s => Assert.Equal(TabWrap.IconFloor, s.Width));
        Assert.True(many.Max(s => s.Row) >= 1);
    }

    [Fact]
    public void A_pinned_tab_keeps_its_width_while_the_others_narrow()
    {
        var natural = new double[] { 44, 44 }.Concat(Enumerable.Repeat(200.0, 12)).ToArray();
        var pinned = natural.Select((_, i) => i < 2).ToArray();
        var slots = Lay(500, natural, pinned: pinned);
        Assert.Equal(44, slots[0].Width);
        Assert.Equal(44, slots[1].Width);
        Assert.True(slots[2].Width < 200);
        Assert.True(slots.Max(s => s.Row) + 1 <= 3);
    }

    [Fact]
    public void A_tab_wider_than_the_row_is_cut_to_it_and_no_room_means_one_row()
    {
        Assert.Equal(300, Lay(300, new double[] { 500 })[0].Width);
        Assert.All(Lay(double.PositiveInfinity, Enumerable.Repeat(150.0, 30).ToArray()), s => Assert.Equal(0, s.Row));
        Assert.All(Lay(0, Enumerable.Repeat(150.0, 5).ToArray()), s => Assert.Equal(0, s.Row));
        Assert.Empty(Lay(400, Array.Empty<double>()));
    }

    [Fact]
    public void Names_given_to_tabs_are_saved_and_read_back()
    {
        string json = MainView.WriteNames(new[] { ("PING#3", "Ping VPN"), ("DNS", "Ünicode \"quoted\" | piped") });
        var names = MainView.ReadNames(json);
        Assert.Equal(2, names.Count);
        Assert.Equal("Ping VPN", names["PING#3"]);
        Assert.Equal("Ünicode \"quoted\" | piped", names["DNS"]);
        Assert.Equal(string.Empty, MainView.WriteNames(Array.Empty<(string, string)>()));
    }

    [Fact]
    public void A_saved_name_that_doesnt_read_is_left_out()
    {
        Assert.Empty(MainView.ReadNames(null));
        Assert.Empty(MainView.ReadNames("not json"));
        Assert.Empty(MainView.ReadNames("[\"a\"]"));
        var names = MainView.ReadNames("{\"PING\": 5, \"DNS\": \"   \", \"CURL\": \"Api\", \"\": \"x\"}");
        Assert.Single(names);
        Assert.Equal("Api", names["CURL"]);
    }

    [Fact]
    public void A_typed_name_is_trimmed_kept_to_one_line_and_capped()
    {
        Assert.Null(MainView.CleanName(null));
        Assert.Null(MainView.CleanName("   "));
        Assert.Equal("Ping VPN", MainView.CleanName("  Ping VPN \n"));
        Assert.Equal("ab", MainView.CleanName("a\u0007b"));
        Assert.Equal(40, MainView.CleanName(new string('x', 60))!.Length);
    }

    // ---- the color every tool keeps (ToolCatalog.Hue -> the Hue.* brushes in Styles/Tokens.axaml, the hue* classes
    // on a tab in MainView.axaml) ----

    private static readonly string[] Hues =
        { "Blue", "Sky", "Cyan", "Teal", "Green", "Lime", "Amber", "Orange", "Red", "Pink", "Purple", "Indigo" };

    [Fact]
    public void Every_tool_has_one_of_the_twelve_colors()
    {
        foreach (var tool in ToolCatalog.All) Assert.Contains(ToolCatalog.Hue(tool.Tag), Hues);
    }

    [Fact]
    public void A_color_is_shared_by_at_most_two_tools_and_never_within_a_group()
    {
        foreach (var same in ToolCatalog.All.GroupBy(t => ToolCatalog.Hue(t.Tag)))
        {
            string[] groups = same.Select(t => t.Group).ToArray();
            Assert.True(groups.Length <= 2, $"{same.Key}: {string.Join(", ", same.Select(t => t.Tag))}");
            Assert.Equal(groups.Length, groups.Distinct().Count());
        }
    }

    [Fact]
    public void An_unknown_tool_falls_back_to_one_color_instead_of_none()
    {
        Assert.Equal("Cyan", ToolCatalog.Hue("CAPTURE"));
        Assert.Equal("Blue", ToolCatalog.Hue("NO SUCH TOOL"));
        Assert.Equal("Blue", ToolCatalog.Hue(null));
    }
}
