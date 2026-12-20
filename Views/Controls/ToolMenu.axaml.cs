using System;
using System.Collections.Generic;
using System.Linq;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Shapes;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.VisualTree;
using Echoes.Helpers;
using Echoes.ViewModels;
using Path = Avalonia.Controls.Shapes.Path;

namespace Echoes.Views.Controls;

/// <summary>What was picked in a <see cref="ToolMenu"/>: the tool, whether another tab of it was asked for (Ctrl, or Cmd,
/// held), and what the box held for it to work on.</summary>
public readonly record struct ToolPick(ToolInfo Tool, bool NewTab, Target Target);

/// <summary>
/// Every tool, to pick one from. Nothing in it is ever hidden or moved, so a tool is always found in the same place; what
/// is typed in the box only marks the tools that answer it, and the others fade where they stand:
/// <list type="bullet">
/// <item>a tool's name, what you want to do, or a tool one stands in for (dig, nmap, Postman): <see cref="ToolCatalog.Match"/>;</item>
/// <item>a host, an address, a URL or a range (<see cref="Target"/>): each tool that can use it says what it would do with
/// it ("open ports"), and is handed it when it is picked.</item>
/// </list>
/// The box keeps the keyboard all along: the arrow keys move the chosen row, Enter opens it, and whatever is typed goes on
/// in the box. The pointer chooses the row it moves over.
/// </summary>
public partial class ToolMenu : UserControl
{
    // Cmd on macOS, Ctrl elsewhere: held on a pick, it asks for another tab
    private static readonly KeyModifiers Command = OperatingSystem.IsMacOS() ? KeyModifiers.Meta : KeyModifiers.Control;

    private const int ColumnCount = 3;

    /// <summary>A tool's row, and the parts of it that change: its name carries the words a search found, its end what the
    /// tool would do with an address, or that it has a tab.</summary>
    private sealed record Row(ToolInfo Tool, Button Line, TextBlock Name, TextBlock Said);

    private readonly Row[] _rows;
    private readonly (int Column, int Place)[] _places;
    private readonly bool[] _answers;          // the tools that answer what is in the box: all of them while it is empty
    private IReadOnlyDictionary<string, (ToolState State, int Tabs)> _open = new Dictionary<string, (ToolState, int)>();
    private Target _target = Target.None;      // what the box holds
    private string _targetSaid = string.Empty;
    private int _at = -1;                      // the chosen row; -1 when nothing answers
    private Point? _pointer;                   // where the pointer was last seen over the menu
    private KeyModifiers _held;                // what was held on the press a row is about to answer

    public ToolMenu()
    {
        InitializeComponent();
        var tools = ToolCatalog.All;
        _places = Places(tools);
        _answers = new bool[tools.Count];
        _rows = new Row[tools.Count];
        var columns = new[] { First, Second, Third };
        for (int i = 0; i < tools.Count; i++)
        {
            var column = columns[_places[i].Column].Children;
            if (StartsGroup(tools, i))
            {
                var heading = new TextBlock { Text = tools[i].Group };
                heading.Classes.Add("menuGroup");
                column.Add(heading);
            }
            _rows[i] = MakeRow(tools[i]);
            column.Add(_rows[i].Line);
        }
        // Enter and the arrows are the menu's before they are the text box's
        Box.AddHandler(KeyDownEvent, OnBoxKey, RoutingStrategies.Tunnel);
        Box.PropertyChanged += (_, e) => { if (e.Property == TextBox.TextProperty) ReadBox(); };
        AddHandler(ContextRequestedEvent, OnContext);
        ReadBox();
    }

    /// <summary>A tool was picked: the shell opens it.</summary>
    public event Action<ToolPick>? Picked;

    /// <summary>The menu is the page (no tab is open), not a drop-down: Escape empties its box, as there is nothing to
    /// close.</summary>
    public bool IsPage { get; init; }

    /// <summary>Ready to pick from: the box empty, the first tool chosen, the tools that have a tab marked.</summary>
    public void Start(IReadOnlyDictionary<string, (ToolState State, int Tabs)> open)
    {
        _open = open;
        _pointer = null;
        if (string.IsNullOrEmpty(Box.Text)) ReadBox();
        else Box.Text = string.Empty;   // (read again as it changes)
    }

    /// <summary>The tools that have a tab, how many, and what runs there: their rows say so.</summary>
    public void ShowOpen(IReadOnlyDictionary<string, (ToolState State, int Tabs)> open)
    {
        _open = open;
        for (int i = 0; i < _rows.Length; i++) SayEnd(i);
    }

    public void FocusBox() => Box.Focus();

    // ---- where the tools stand ----

    private static bool StartsGroup(IReadOnlyList<ToolInfo> tools, int i) => i == 0 || tools[i].Group != tools[i - 1].Group;

    /// <summary>Where each tool stands: its column (a column to a group, the last one for every group left) and its place
    /// down that column, where a heading takes one too.</summary>
    internal static (int Column, int Place)[] Places(IReadOnlyList<ToolInfo> tools)
    {
        var places = new (int Column, int Place)[tools.Count];
        int column = -1, place = 0;
        for (int i = 0; i < tools.Count; i++)
        {
            if (StartsGroup(tools, i))
            {
                if (column < ColumnCount - 1)
                {
                    column++;
                    place = 0;
                }
                place++;
            }
            places[i] = (column, place++);
        }
        return places;
    }

    /// <summary>The row an arrow key goes to. Down and up walk the tools that answer in their order, column after column,
    /// and round at the ends; left and right go to the one most in line in the nearest column that way with any.</summary>
    internal static int Step(IReadOnlyList<(int Column, int Place)> places, IReadOnlyList<bool> answers, int at, Key way)
    {
        int count = places.Count;
        if (at < 0 || at >= count) return -1;
        if (way is Key.Down or Key.Up)
        {
            int by = way == Key.Down ? 1 : count - 1;
            for (int i = (at + by) % count; i != at; i = (i + by) % count)
                if (answers[i]) return i;
            return at;
        }
        int side = way == Key.Right ? 1 : -1;
        int to = at, across = int.MaxValue, along = int.MaxValue;
        for (int i = 0; i < count; i++)
        {
            int columns = (places[i].Column - places[at].Column) * side;
            if (columns <= 0 || !answers[i]) continue;
            int rows = Math.Abs(places[i].Place - places[at].Place);
            if (columns < across || (columns == across && rows < along)) (to, across, along) = (i, columns, rows);
        }
        return to;
    }

    // ---- the rows ----

    private Row MakeRow(ToolInfo tool)
    {
        var name = new TextBlock();
        name.Classes.Add("menuName");
        Grid.SetColumn(name, 1);
        var said = new TextBlock();
        said.Classes.Add("menuSaid");
        Grid.SetColumn(said, 2);
        var line = new Button
        {
            Content = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,Auto,*"), Children = { MakeBadge(tool), name, said } },
        };
        line.Classes.Add("menuTool");
        AutomationProperties.SetName(line, tool.Title);
        AutomationProperties.SetHelpText(line, tool.Summary);
        // Button.Click says nothing about the keyboard: what was held is taken on the way in
        line.AddHandler(PointerPressedEvent, (_, e) => _held = e.KeyModifiers, RoutingStrategies.Tunnel);
        line.Click += (_, _) => Pick(tool, _held.HasFlag(Command));
        return new Row(tool, line, name, said);
    }

    // The tool's glyph in its own color (ToolCatalog.Hue), as on its tab.
    private static Border MakeBadge(ToolInfo tool)
    {
        string hue = "Hue." + ToolCatalog.Hue(tool.Tag);
        var glyph = new Path { Data = Application.Current is { } app && app.TryGetResource(tool.IconKey, null, out var data) ? data as Geometry : null };
        glyph.Classes.Add("ico");
        glyph.Bind(Shape.StrokeProperty, glyph.GetResourceObservable(hue));
        var badge = new Border { Child = glyph };
        badge.Classes.Add("menuBadge");
        badge.Bind(Border.BackgroundProperty, badge.GetResourceObservable(hue + ".Soft"));
        badge.Bind(Border.BorderBrushProperty, badge.GetResourceObservable(hue + ".Edge"));
        return badge;
    }

    private void Pick(ToolInfo tool, bool newTab)
    {
        _held = KeyModifiers.None;
        Picked?.Invoke(new ToolPick(tool, newTab, _target));
    }

    // The row a pointer event came from; -1 for the rest of the menu.
    private int RowAt(object? source)
    {
        for (var v = source as Visual; v is not null && !ReferenceEquals(v, this); v = v.GetVisualParent())
            if (v is Button line) return Array.FindIndex(_rows, row => ReferenceEquals(row.Line, line));
        return -1;
    }

    // The pointer chooses the row it moves over. One that only rests where the menu came up (Ctrl+T, the last tab closed)
    // chooses nothing: the system reports it as a move too, without its place having changed.
    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var now = e.GetPosition(this);
        bool moved = _pointer is { } was && was != now;
        _pointer = now;
        if (!moved) return;
        int at = RowAt(e.Source);
        if (at >= 0 && at != _at) Choose(at);
    }

    // ---- what is in the box ----

    // Read on every keystroke: which tools answer it, and the best of them, which is the one chosen (an address: the tool
    // its kind calls for, Target.Suggests; words: the best match; an empty box: the first tool). When nothing answers, no
    // row fades and none is chosen, and the corner says so.
    private void ReadBox()
    {
        string typed = (Box.Text ?? string.Empty).Trim();
        _target = Target.Read(typed);
        var words = _target.Kind == TargetKind.Words ? typed.Split(' ', StringSplitOptions.RemoveEmptyEntries) : Array.Empty<string>();
        int best = -1, most = 0;
        for (int i = 0; i < _rows.Length; i++)
        {
            var tool = _rows[i].Tool;
            int score = _target.Kind switch
            {
                TargetKind.None => 1,
                TargetKind.Words => ToolCatalog.Match(tool, words),
                _ => _target.Verb(tool.Tag) is null ? 0 : tool.Tag == _target.Suggests ? 2 : 1,
            };
            _answers[i] = score > 0;
            if (score > most) (best, most) = (i, score);
        }
        _targetSaid = _target.IsAddress ? SayTarget(_answers.Count(yes => yes)) : string.Empty;
        for (int i = 0; i < _rows.Length; i++)
        {
            _rows[i].Line.Classes.Set("dim", best >= 0 && !_answers[i]);
            WriteName(_rows[i].Name, _rows[i].Tool.Title, words);
            SayEnd(i);
        }
        Choose(best);
    }

    private void Choose(int at)
    {
        if (_at >= 0) _rows[_at].Line.Classes.Set("at", false);
        _at = at;
        if (at >= 0) _rows[at].Line.Classes.Set("at", true);
        TellChosen();
    }

    // The corner says what the chosen tool does, and what it is like or, with an address in the box, what that was taken
    // for; the end of the box says what Enter does.
    private void TellChosen()
    {
        string typed = (Box.Text ?? string.Empty).Trim();
        if (_at < 0)
        {
            AboutTitle.Text = "No tool answers “" + typed + "”";
            AboutMore.Text = "Try what you want to do: ports, certificate, speed.";
            Hint.Text = string.Empty;
            return;
        }
        var tool = _rows[_at].Tool;
        AboutTitle.Text = tool.Title + "  ·  " + tool.Summary;
        AboutMore.Text = _target.IsAddress ? _targetSaid : tool.SimilarTo is { } like ? "Like " + like : tool.Details.FirstOrDefault();
        Hint.Text = typed.Length == 0 ? Command == KeyModifiers.Meta ? "⌘T" : "Ctrl+T"
                  : "Enter opens " + tool.Title + (_target.Verb(tool.Tag) is null ? string.Empty : " with it");
    }

    // What an address was taken for, how many tools can use it and, where the history knows it, the last tool it was typed
    // into. Nothing is looked up: it says only what the app already knows.
    private string SayTarget(int tools)
    {
        string named = _target.Named;
        string said = char.ToUpperInvariant(named[0]) + named[1..] + "  ·  " + (tools == 1 ? "1 tool" : tools + " tools") + " can use it";
        foreach (var tool in ToolCatalog.All)
            if (tool.SubjectKey is { } key
                && HistoryService.Instance.Get(key).Any(was => string.Equals(was, _target.Text, StringComparison.OrdinalIgnoreCase)))
                return said + "  ·  you had it in " + tool.Title;
        return said;
    }

    // The end of a row: with an address in the box, what the tool would do with it; else that it has a tab (picking it goes
    // there), or how many, in the color of what runs in them.
    private void SayEnd(int i)
    {
        var (tool, _, _, said) = _rows[i];
        string? verb = _target.Verb(tool.Tag);
        bool has = _open.TryGetValue(tool.Tag, out var open) && !_target.IsAddress;
        said.Text = verb ?? (!has ? string.Empty : open.Tabs > 1 ? open.Tabs + " tabs" : open.State switch
        {
            ToolState.Running => "running",
            ToolState.Waiting => "waiting",
            ToolState.Down => "down",
            _ => "open",
        });
        said.Classes.Set("verb", verb is not null);
        said.Classes.Set("running", has && open.State == ToolState.Running);
        said.Classes.Set("waiting", has && open.State == ToolState.Waiting);
        said.Classes.Set("down", has && open.State == ToolState.Down);
    }

    // A tool's name with the words a search found marked; plain with none.
    private static void WriteName(TextBlock block, string text, IReadOnlyList<string> words)
    {
        block.Inlines ??= new InlineCollection();
        block.Inlines.Clear();
        if (words.Count == 0)
        {
            block.Text = text;
            return;
        }
        // every place a word was found, so overlapping words make one marked stretch
        var found = new bool[text.Length];
        foreach (string word in words)
            for (int at = text.IndexOf(word, StringComparison.OrdinalIgnoreCase); at >= 0;
                 at = text.IndexOf(word, at + 1, StringComparison.OrdinalIgnoreCase))
                for (int i = at; i < at + word.Length && i < text.Length; i++) found[i] = true;
        block.Text = null;
        for (int start = 0; start < text.Length;)
        {
            int end = start;
            while (end < text.Length && found[end] == found[start]) end++;
            var run = new Run(text[start..end]);
            if (found[start]) run.Classes.Add("hit");
            block.Inlines.Add(run);
            start = end;
        }
    }

    // ---- keys ----

    // Enter opens the chosen tool (with Ctrl, or Cmd, in another tab), up and down choose the next one that answers. Left
    // and right are the text's own once there is any; in an empty box they go to the column beside.
    private void OnBoxKey(object? sender, KeyEventArgs e)
    {
        bool plain = e.KeyModifiers == KeyModifiers.None, empty = string.IsNullOrEmpty(Box.Text);
        switch (e.Key)
        {
            case Key.Enter when plain || e.KeyModifiers == Command:
                if (_at >= 0) Pick(_rows[_at].Tool, !plain);
                break;
            case Key.Up or Key.Down when plain:
            case Key.Left or Key.Right when plain && empty:
                Choose(Step(_places, _answers, _at, e.Key));
                break;
            case Key.Escape when plain && IsPage && !empty:
                Box.Text = string.Empty;
                break;
            default:
                return;
        }
        e.Handled = true;
    }

    // ---- a tool's own menu, and its details ----

    private void OnContext(object? sender, ContextRequestedEventArgs e)
    {
        int at = RowAt(e.Source);
        if (at < 0) return;
        e.Handled = true;
        var (tool, line, _, _) = _rows[at];
        Choose(at);
        var menu = new MenuFlyout();
        if (tool.AllowsMany)
        {
            var another = new MenuItem { Header = "Open in another tab" };
            another.Click += (_, _) => Pick(tool, newTab: true);
            menu.Items.Add(another);
        }
        var about = new MenuItem { Header = "What " + tool.Title + " does" };
        about.Click += (_, _) => ShowDetails(tool, line);
        menu.Items.Add(about);
        menu.ShowAt(line, showAtPointer: true);
    }

    // What the tool does, its main features, what it is like, how its tabs work, and Open.
    private void ShowDetails(ToolInfo tool, Control anchor)
    {
        var badge = MakeBadge(tool);
        badge.Classes.Add("large");
        var title = new TextBlock { Text = tool.Title };
        title.Classes.Add("infoTitle");
        var names = new StackPanel { Margin = new Thickness(10, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center, Children = { title, Muted(tool.Summary) } };
        Grid.SetColumn(names, 1);
        var head = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*"), Children = { badge, names } };

        var points = new StackPanel { Spacing = 5 };
        foreach (string detail in tool.Details)
        {
            var mark = new TextBlock { Text = "•" };
            mark.Classes.Add("infoPoint");
            var said = new TextBlock { Text = detail };
            said.Classes.Add("infoPoint");
            Grid.SetColumn(said, 1);
            points.Children.Add(new Grid { ColumnDefinitions = new ColumnDefinitions("14,*"), Children = { mark, said } });
        }

        var panel = new StackPanel { Spacing = 10, Width = 300, Children = { head, points } };
        if (tool.SimilarTo is { } similar) panel.Children.Add(Muted("Similar to " + similar));
        panel.Children.Add(Muted(tool.AllowsMany
            ? "Opens in as many tabs as you like, each with its own inputs."
            : "Has one tab: opening it again goes there."));
        var open = new Button { Content = "Open", HorizontalAlignment = HorizontalAlignment.Right };
        open.Classes.Add("primary");
        panel.Children.Add(open);

        var flyout = new Flyout { Content = panel, Placement = PlacementMode.BottomEdgeAlignedLeft };
        open.Click += (_, _) =>
        {
            flyout.Hide();
            Pick(tool, newTab: false);
        };
        flyout.ShowAt(anchor);

        static TextBlock Muted(string text)
        {
            var block = new TextBlock { Text = text };
            block.Classes.Add("infoMuted");
            return block;
        }
    }
}
