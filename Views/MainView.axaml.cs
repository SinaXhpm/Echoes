using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Chrome;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Shapes;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Echoes.Helpers;
using Echoes.ViewModels;
using Echoes.Views.Controls;

namespace Echoes.Views;

/// <summary>
/// The desktop shell: a top bar of tabs, as in a browser, over the chosen tab's page. A tab is one tool, picked from the
/// launcher (<see cref="ToolMenu"/>: every tool by its name). The + after the tabs drops the launcher down over the page;
/// with no tab open, the launcher is the page. A tool that makes sense twice (Ping, DNS, cURL, SSH …,
/// <see cref="ToolInfo.AllowsMany"/>) opens in as many tabs as you like, each with its own inputs
/// (<see cref="ToolStore"/>); the others have one tab, and opening them again goes there. Closing a tab ends what runs in
/// it (asking first while something runs). The open tabs come back at the next start, each with its inputs, nothing
/// running.
/// </summary>
public partial class MainView : UserControl
{
    public static readonly StyledProperty<bool> IsLauncherOpenProperty =
        AvaloniaProperty.Register<MainView, bool>(nameof(IsLauncherOpen));

    /// <summary>The launcher is the page: no tab is chosen.</summary>
    public bool IsLauncherOpen { get => GetValue(IsLauncherOpenProperty); set => SetValue(IsLauncherOpenProperty, value); }

    public static readonly StyledProperty<double> CaptionSpaceProperty =
        AvaloniaProperty.Register<MainView, double>(nameof(CaptionSpace), 144);

    /// <summary>The width kept free at the end of the top bar for the caption buttons Avalonia draws there (Windows,
    /// Linux); measured once the window shows (<see cref="FitCaptionSpace"/>), 144 until then (three 46 wide, 2
    /// apart, and 2 before them).</summary>
    public double CaptionSpace { get => GetValue(CaptionSpaceProperty); set => SetValue(CaptionSpaceProperty, value); }

    // profile keys: the tabs in bar order ('|'-separated: tags hold spaces; see NavTabItem.SaveKey), the chosen one's index,
    // the pinned ones (their keys, '|'-separated) and the names given to tabs (a JSON object, key → name)
    private const string TabsKey = "shell.tabs", TabKey = "shell.tab", PinnedKey = "shell.pinned", NamesKey = "shell.names";

    // a name given to a tab: at most this long
    private const int MaxTabName = 40;

    // Cmd on macOS, Ctrl elsewhere: open a tool, close a tab
    private static readonly KeyModifiers Command = OperatingSystem.IsMacOS() ? KeyModifiers.Meta : KeyModifiers.Control;

    private long _useCounter;
    private int _nextInstance = 1;
    private bool _restored;
    private TabStripPanel? _strip;
    private MainViewModel? _vm;

    // A tool's first tab keeps its view-model (MainViewModel holds it) when it is closed; its page is kept too, and comes
    // back as it was when the tool is opened again (cURL's web view included).
    private readonly Dictionary<string, Decorator> _mainHosts = new();

    public MainView()
    {
        InitializeComponent();
        ApplyTabSize(MainViewModel.SavedTabSize());
        ApplyTabRows(MainViewModel.SavedTabRows());
        MainTabs.AddHandler(NavTabItem.CloseRequestedEvent, (_, e) => { if (e.Source is NavTabItem tab) RequestClose(tab); });
        MainTabs.TemplateApplied += (_, e) =>
        {
            if (e.NameScope.Find<Button>("PART_NewTab") is { } plus)
            {
                _plus = plus;
                plus.Click += (_, _) =>
                {
                    var keys = _keysBeforePress;
                    _keysBeforePress = null;
                    OpenLauncher(keys);
                };
                ToolTip.SetTip(plus, "Open a tool (" + (Command == KeyModifiers.Meta ? "⌘T" : "Ctrl+T") + ")");
            }
            if (e.NameScope.Find<Panel>("PART_TopBar") is { } bar)
            {
                _topBar = bar;
                bar.SizeChanged += (_, _) => FitLauncher();
                // a press on the + takes the keyboard focus before its click comes: what had it is seen on the way in
                bar.AddHandler(PointerPressedEvent, (_, e) => _keysBeforePress =
                    e.Source is Visual on && _plus?.IsVisualAncestorOf(on) == true ? Focused : null, RoutingStrategies.Tunnel);
            }
        };
        // (the shell's own keys are watched on the window: OnAttachedToVisualTree)
        RestoreTabs();
        Loaded += async (s, e) =>
        {
            if (_strip is null && MainTabs.ItemsPanelRoot is TabStripPanel strip)
            {
                _strip = strip;
                strip.Reordered += (dragged, at) => { if (dragged is NavTabItem tab) MoveTab(tab, at); };
            }
            ApplyTabSize(MainViewModel.SavedTabSize());   // the window's title bar too, now that there is one
            FitCaptionSpace();
            FocusLauncher();
            if (DataContext is MainViewModel vm)
            {
                await vm.CheckForUpdatesIfStale();
            }
        };
    }

    // The caption buttons are drawn by Avalonia over the end of the bar, each marked with its role (as tall as the bar,
    // in one row with About: MainWindow, the CaptionButton* keys). With no maximize (MainWindow),
    // the maximize and full-screen ones are only greyed-out buttons, so they go; the bar then keeps exactly the width the
    // others take, whatever the theme or scale, and 2 more, the gap the caption buttons have between them, so the row
    // runs on evenly from About. None found (macOS's native traffic lights, a headless run): the defaults stay.
    private void FitCaptionSpace()
    {
        if (TopLevel.GetTopLevel(this) is not Window window) return;
        Visual root = window;
        while (root.GetVisualParent() is { } up) root = up;
        double left = double.PositiveInfinity;
        bool hid = false;
        foreach (var v in root.GetVisualDescendants())
        {
            var role = WindowDecorationProperties.GetElementRole(v);
            if (role is WindowDecorationsElementRole.MaximizeButton or WindowDecorationsElementRole.FullScreenButton
                && !window.CanMaximize && v is Control off)
            {
                hid |= off.IsVisible;
                off.IsVisible = false;   // their stack is right-aligned: close stays put, minimize moves up to it
                continue;
            }
            if (role is WindowDecorationsElementRole.CloseButton or WindowDecorationsElementRole.MinimizeButton
                    or WindowDecorationsElementRole.MaximizeButton or WindowDecorationsElementRole.FullScreenButton
                && v.IsEffectivelyVisible && v.TranslatePoint(default, window) is { } at)
                left = Math.Min(left, at.X);
        }
        if (!double.IsInfinity(left) && left > 0 && left < window.Bounds.Width)
            CaptionSpace = window.Bounds.Width - left + 2;
        // ... to the device pixel, though: their stack, a button shorter, is laid out again, and may round a pixel the
        // other way. Measured again once it has been.
        if (hid) Dispatcher.UIThread.Post(FitCaptionSpace, DispatcherPriority.Background);
    }

    // ---- tab size ----

    private Panel? _topBar;

    /// <summary>The top row of the bar for a tab size (0 Compact, 1 Normal, 2 Large): a row of tabs (31, 41, 46) and 8
    /// above it, the height of the caption buttons and of the window's title bar.</summary>
    internal static double BarHeight(int size) => size switch { 0 => 39, 2 => 54, _ => 49 };

    // The tab size the About box sets: the tab control's class (Compact or Large; Normal has none), and the caption
    // buttons' row: their height (Fluent's CaptionButtonHeight) and the window's title bar, which Avalonia draws them in.
    private void ApplyTabSize(int size)
    {
        MainTabs.Classes.Set("tabsCompact", size == 0);
        MainTabs.Classes.Set("tabsLarge", size == 2);
        double bar = BarHeight(size);
        if (_topBar is { } top) top.MinHeight = bar;   // with no tab open there is no row of tabs to give it its height
        if (Application.Current is { } app
            && !(app.Resources.TryGetValue("CaptionButtonHeight", out var held) && held is double h && h == bar))
            app.Resources["CaptionButtonHeight"] = bar;
        if (TopLevel.GetTopLevel(this) is Window window && !OperatingSystem.IsMacOS())
            window.ExtendClientAreaTitleBarHeightHint = bar;
        Dispatcher.UIThread.Post(FitCaptionSpace, DispatcherPriority.Background);
    }

    // One row (the tabs narrow as more open) or several (the default): the tab control's class, which sets the row's
    // MaxRows.
    private void ApplyTabRows(int rows) => MainTabs.Classes.Set("oneRow", rows == 0);

    private void OnModelChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (_vm is not { } vm) return;
        if (e.PropertyName == nameof(MainViewModel.TabSizeChoice)) ApplyTabSize(vm.TabSizeChoice);
        else if (e.PropertyName == nameof(MainViewModel.TabRowsChoice)) ApplyTabRows(vm.TabRowsChoice);
    }

    // The launcher starts below the bar, however tall that is (the tab size, its rows of tabs).
    private void FitLauncher()
    {
        if (_topBar is { Bounds.Height: > 0 } bar) Launcher.Margin = new Thickness(0, bar.Bounds.Height, 0, 0);
    }

    private IEnumerable<NavTabItem> Tabs => MainTabs.Items.OfType<NavTabItem>();

    private NavTabItem? Current => MainTabs.SelectedItem as NavTabItem;

    private static Geometry? Glyph(string key)
        => Application.Current is { } app && app.TryGetResource(key, null, out var value) ? value as Geometry : null;

    // ---- tabs ----

    private NavTabItem MakeTab(ToolInfo tool, int instanceId)
    {
        var store = ToolStore.ForTab(instanceId);
        var tab = new NavTabItem(tool, instanceId, store) { Glyph = Glyph(tool.IconKey) };
        if (instanceId == 0 && _mainHosts.Remove(tool.Tag, out var host)) tab.Content = host;
        if (tool.SubjectKey is { } key)
        {
            // what the tab works on follows its last input ("Ping · 1.1.1.1"); the store may raise it off the UI thread
            tab.SubjectWatch = changed => { if (changed == key) Dispatcher.UIThread.Post(() => Label(tab)); };
            store.LastChanged += tab.SubjectWatch;
        }
        tab.ContextRequested += OnTabContextRequested;
        tab.DoubleTapped += OnTabDoubleTapped;
        tab.StateChanged += OnTabStateChanged;
        Label(tab);
        return tab;
    }

    // what runs in a tab changed: the launcher's word for its tool follows
    private void OnTabStateChanged(object? sender, EventArgs e) => MarkLauncher();

    // "Ping", or "Ping · 1.1.1.1" once it has worked on something; the tooltip says it in full.
    private static void Label(NavTabItem tab)
    {
        var tool = tab.Tool;
        string? subject = tool.SubjectKey is { } key ? tab.Store.PeekLast(key) : null;
        string? shown = Short(subject);
        string header = tab.CustomName ?? (shown is null ? tool.Header : tool.Header + " · " + shown);
        tab.Header = header;
        string about = subject is { Length: > 0 } ? tool.Title + ": " + subject.Trim() : tool.Title + ": " + tool.Summary;
        tab.Tip = tab.CustomName is null ? about : tab.CustomName + " · " + about;
        AutomationProperties.SetName(tab, header);
    }

    // A URL shows its host, a pasted list its first line, anything long its start.
    private static string? Short(string? subject)
    {
        if (string.IsNullOrWhiteSpace(subject)) return null;
        string s = subject.Trim();
        int line = s.IndexOfAny(new[] { '\r', '\n' });
        if (line >= 0) s = s[..line].TrimEnd() + " …";
        else if (s.Contains("://", StringComparison.Ordinal) && Uri.TryCreate(s, UriKind.Absolute, out var uri) && uri.Host.Length > 0)
            s = uri.Host;
        return s.Length > 26 ? s[..25] + "…" : s;
    }

    private void RestoreTabs()
    {
        var profile = ProfileService.Instance;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        // The chosen tab is saved as its place in the list. An entry that doesn't come back (a tool that is gone, a new tab
        // an earlier build kept as "NEW") leaves the choice to the tab before it.
        string? chosen = profile.GetSetting(TabKey);
        if (!int.TryParse(chosen, NumberStyles.None, CultureInfo.InvariantCulture, out int chosenAt)) chosenAt = -1;
        NavTabItem? pick = null;
        int place = -1;
        foreach (var entry in (profile.GetSetting(TabsKey) ?? "").Split('|', StringSplitOptions.RemoveEmptyEntries))
        {
            place++;
            if (!seen.Add(entry)) continue;
            int hash = entry.IndexOf('#');
            if (ToolCatalog.Find(hash < 0 ? entry : entry[..hash]) is not { } tool) continue;
            int id = 0;
            if (hash >= 0 && (!tool.AllowsMany
                              || !int.TryParse(entry.AsSpan(hash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out id)
                              || id <= 0))
                continue;
            var tab = MakeTab(tool, id);
            MainTabs.Items.Add(tab);
            if (place <= chosenAt) pick = tab;
            _nextInstance = Math.Max(_nextInstance, id + 1);
        }
        // the copies of tabs that aren't open any more (a crash between closing one and saving the list, a closed tab
        // that could have been reopened)
        ToolStore.RemoveOrphans(Tabs.Where(t => t.InstanceId > 0).Select(t => t.InstanceId).ToList());

        // the names given to tabs, and the pinned ones: first, in their order
        var names = ReadNames(profile.GetSetting(NamesKey));
        var pinned = new HashSet<string>((profile.GetSetting(PinnedKey) ?? "").Split('|', StringSplitOptions.RemoveEmptyEntries),
                                         StringComparer.Ordinal);
        foreach (var tab in Tabs)
        {
            if (names.TryGetValue(tab.SaveKey, out var name))
            {
                tab.CustomName = name;
                Label(tab);
            }
            tab.IsPinned = pinned.Contains(tab.SaveKey);
        }
        var order = Tabs.Where(t => t.IsPinned).Concat(Tabs.Where(t => !t.IsPinned)).ToList();
        if (!order.SequenceEqual(Tabs))
        {
            MainTabs.Items.Clear();
            foreach (var tab in order) MainTabs.Items.Add(tab);
        }

        pick ??= Tabs.FirstOrDefault(t => t.SaveKey == chosen) ?? Tabs.FirstOrDefault();   // an earlier build saved the tool's tag
        if (pick is not null) pick.LastUsed = ++_useCounter;
        MainTabs.SelectedItem = pick;   // its page is built once the view-model is here (OnDataContextChanged)
        IsLauncherOpen = pick is null;
        _restored = true;
    }

    private void SaveTabs()
    {
        if (!_restored) return;
        var tabs = Tabs.ToList();
        string list = string.Join('|', tabs.Select(t => t.SaveKey));
        string chosen = Math.Max(0, Current is { } cur ? tabs.IndexOf(cur) : 0).ToString(CultureInfo.InvariantCulture);
        string pins = string.Join('|', tabs.Where(t => t.IsPinned).Select(t => t.SaveKey));
        string names = WriteNames(tabs.Where(t => t.CustomName is not null).Select(t => (t.SaveKey, t.CustomName!)));
        var profile = ProfileService.Instance;
        // the profile writes on any set: only when something really changed
        if (profile.GetSetting(TabsKey) != list || profile.GetSetting(TabKey) != chosen
            || (profile.GetSetting(PinnedKey) ?? "") != pins || (profile.GetSetting(NamesKey) ?? "") != names)
            profile.SetMany((TabsKey, list), (TabKey, chosen), (PinnedKey, pins), (NamesKey, names));
    }

    /// <summary>The saved names of tabs (a JSON object, a tab's key → its name): each trimmed and capped, anything else
    /// left out. Empty for nothing saved or a value that doesn't read.</summary>
    internal static Dictionary<string, string> ReadNames(string? json)
    {
        var names = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(json)) return names;
        try
        {
            if (System.Text.Json.Nodes.JsonNode.Parse(json) is not System.Text.Json.Nodes.JsonObject o) return names;
            foreach (var (key, value) in o)
                if (key.Length > 0 && value is System.Text.Json.Nodes.JsonValue v && v.TryGetValue<string>(out var s)
                    && CleanName(s) is { } name)
                    names[key] = name;
        }
        catch (System.Text.Json.JsonException) { }
        return names;
    }

    /// <summary>The names to save: a JSON object (key → name); "" when no tab has one.</summary>
    internal static string WriteNames(IEnumerable<(string Key, string Name)> names)
    {
        var o = new System.Text.Json.Nodes.JsonObject();
        foreach (var (key, name) in names) o[key] = name;
        return o.Count == 0 ? string.Empty : o.ToJsonString();
    }

    /// <summary>A name typed for a tab as it is kept: trimmed, one line, at most <see cref="MaxTabName"/> characters; null
    /// for nothing (the tool's own label again).</summary>
    internal static string? CleanName(string? typed)
    {
        if (string.IsNullOrWhiteSpace(typed)) return null;
        var one = new string(typed.Where(c => !char.IsControl(c)).ToArray()).Trim();
        if (one.Length == 0) return null;
        return one.Length > MaxTabName ? one[..MaxTabName].TrimEnd() : one;
    }

    /// <summary>Opens a tool as a hand-off or a script does: its most recently used tab, or a new one.</summary>
    public void OpenTool(string tag)
    {
        if (ToolCatalog.Find(tag) is { } tool) ShowTool(tool, null);
    }

    // A tool picked in the launcher. It goes to its open tab when it has one, so a second pick doesn't quietly pile up
    // tabs; asked for another (Ctrl, or Cmd, held), it gets one. A new tab goes to the end of the bar, where the + is. An
    // address typed over the tools goes with it, into the box it belongs in.
    private void OpenFromLauncher(ToolInfo tool, bool newTab = false, Target target = default)
    {
        _focusBefore = null;   // the keys go to the tool, not back to where they were
        _drop?.Hide();
        var tab = TabFor(tool, reuseOpen: !newTab);
        Place(tab, atEnd: true);
        HandTarget(tool, tab, target);
        FocusPage(tab);
    }

    // What the launcher's box held goes into the tool's own box where it can use it (Target, IToolTarget): Ping opens on
    // the host, cURL on the URL, the scanner on the range. Nothing is run: the tool is left ready, as a pick always was.
    private void HandTarget(ToolInfo tool, NavTabItem tab, Target target)
    {
        if (_vm is null || target.Verb(tool.Tag) is null) return;
        BuildPage(tab, _vm);
        if (tab.ViewModel is IToolTarget takes) takes.TakeTarget(target.For(tool.Tag));
    }

    // A tool picked in the launcher is about to be used: its first field takes the keys (Ping's host, DNS's domain, the
    // scanner's targets), so search, Enter, an address, Enter runs it without the mouse. Focused as Tab would, which
    // selects what the field still holds from last time: typing replaces it, Enter runs it again. Posted: the page is
    // built and laid out first. A number spinner is a setting, not what the tool works on, so it doesn't count, and a
    // tool with no field to type in (Network, Device, Speed Test) is left as it is.
    private void FocusPage(NavTabItem tab)
    {
        Dispatcher.UIThread.Post(() =>
        {
            if (!ReferenceEquals(Current, tab) || IsAboutOpen() || tab.Content is not Decorator host) return;
            var field = ToolViews.ViewIn(host)?.GetVisualDescendants().OfType<TextBox>()
                .FirstOrDefault(box => box.IsEffectivelyVisible && box.IsEffectivelyEnabled && box.Focusable && !box.IsReadOnly
                                       && box.FindAncestorOfType<NumericUpDown>() is null);
            field?.Focus(NavigationMethod.Tab);
        }, DispatcherPriority.Background);
    }

    private void ShowTool(ToolInfo tool, Action<object>? apply)
    {
        var tab = TabFor(tool, reuseOpen: true);
        Place(tab);
        if (apply is null || _vm is null) return;
        BuildPage(tab, _vm);
        if (tab.ViewModel is { } model) apply(model);
    }

    // The tab a tool opens in: its first tab when that isn't open; else the open one (a hand-off, or a tool with one tab);
    // else a further tab, starting with its main input empty.
    private NavTabItem TabFor(ToolInfo tool, bool reuseOpen)
    {
        var open = Tabs.Where(t => t.Tool.Tag == tool.Tag).ToList();
        if (open.Count > 0 && (reuseOpen || !tool.AllowsMany)) return open.MaxBy(t => t.LastUsed)!;
        if (!open.Any(t => t.InstanceId == 0)) return MakeTab(tool, 0);
        var tab = MakeTab(tool, _nextInstance++);
        if (tool.SubjectKey is { } key) tab.Store.StartFresh(key);
        Label(tab);
        return tab;
    }

    // Shows a tab: one in the bar already is chosen; a new one goes right after the chosen tab, or to the end of the bar
    // (picked from the launcher, or not to be chosen).
    private void Place(NavTabItem tab, bool atEnd = false, bool select = true)
    {
        var items = MainTabs.Items;
        if (!items.Contains(tab))
            items.Insert(!atEnd && select && Current is { } cur ? items.IndexOf(cur) + 1 : items.Count, tab);
        if (select) MainTabs.SelectedItem = tab;
        SaveTabs();
        MarkLauncher();
    }

    // A tool started by itself (the Monitor at launch) gets a tab if it has none: closing that tab is how it stops. The tab
    // goes at the end, not chosen (its dot says it runs): the app still opens on the page it would have, the tools to
    // pick from when no tabs were saved.
    private void ShowStarted(ToolInfo tool)
    {
        if (Tabs.Any(t => t.Tool.Tag == tool.Tag)) return;
        var tab = MakeTab(tool, 0);
        tab.ViewModel = _vm?.MainTool(tool.Tag);   // it runs already: closing the tab asks first
        Place(tab, select: false);
    }

    private void Duplicate(NavTabItem source)
    {
        if (source.Tool is not { AllowsMany: true } tool) return;
        // what the source has typed but not yet written goes into the copy too
        try { (source.ViewModel as IPendingSave)?.FlushPendingSave(); }
        catch (Exception ex) { CrashLog.Write("MainView.Duplicate", ex); }
        var tab = MakeTab(tool, _nextInstance++);
        tab.Store.CopyFrom(source.Store, tool.SubjectKey);
        Label(tab);
        MainTabs.Items.Insert(MainTabs.Items.IndexOf(source) + 1, tab);
        MainTabs.SelectedItem = tab;
    }

    // A tab goes to another place in the bar (dragged there, or Ctrl+Shift+PageUp / PageDown). The chosen tab itself
    // stays where the tab control has it and the tabs it passes are moved around it, one by one: taking the chosen tab
    // out of the bar would take its page off the screen for a moment, and the keyboard focus out of its fields.
    private void MoveTab(NavTabItem tab, int to)
    {
        var items = MainTabs.Items;
        int from = items.IndexOf(tab);
        // the pinned tabs stay first: a pinned one among them, the others after them
        int pinned = Tabs.Count(t => t.IsPinned);
        to = tab.IsPinned ? Math.Clamp(to, 0, Math.Max(0, pinned - 1)) : Math.Clamp(to, Math.Min(pinned, items.Count - 1), items.Count - 1);
        if (from < 0 || from == to) return;
        if (!ReferenceEquals(Current, tab))
        {
            items.RemoveAt(from);
            items.Insert(to, tab);
        }
        else
        {
            for (int at = from; at != to;)
            {
                int beside = to > at ? at + 1 : at - 1;
                var passed = items[beside];
                items.RemoveAt(beside);
                items.Insert(at, passed);   // on the other side of the tab now
                at = beside;
            }
        }
        SaveTabs();
    }

    // Pinned: at the end of the pinned tabs; unpinned: right after them.
    private void SetPinned(NavTabItem tab, bool pinned)
    {
        if (tab.IsPinned == pinned) return;
        int before = Tabs.Count(t => t.IsPinned);
        tab.IsPinned = pinned;
        MoveTab(tab, pinned ? before : before - 1);
        SaveTabs();
    }

    // ---- a name of its own ----

    // A double click on a tab (not on its close button) renames it.
    private void OnTabDoubleTapped(object? sender, TappedEventArgs e)
    {
        if (sender is not NavTabItem tab) return;
        for (var v = e.Source as Visual; v is not null && !ReferenceEquals(v, tab); v = v.GetVisualParent())
            if (v is Button) return;
        e.Handled = true;
        Rename(tab);
    }

    // A box under the tab with its name: Enter (or Rename) keeps what is typed, Automatic (or an empty box) goes back to
    // the tool's own label, Escape leaves it as it was.
    private void Rename(NavTabItem tab)
    {
        var flyout = new Flyout { Placement = PlacementMode.BottomEdgeAlignedLeft };
        var box = new TextBox { Text = tab.CustomName ?? tab.Header as string ?? string.Empty, MaxLength = MaxTabName, Width = 240 };
        box.Classes.Add("field");
        AutomationProperties.SetName(box, "Tab name");
        var save = new Button { Content = "Rename" };
        save.Classes.Add("primary");
        var auto = new Button { Content = "Automatic", IsEnabled = tab.CustomName is not null };
        auto.Classes.Add("secondary");
        ToolTip.SetTip(auto, "The tool's own name, with what it works on");
        void Keep(string? name)
        {
            flyout.Hide();
            tab.CustomName = CleanName(name);
            Label(tab);
            SaveTabs();
        }
        save.Click += (_, _) => Keep(box.Text);
        auto.Click += (_, _) => Keep(null);
        box.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter) { Keep(box.Text); e.Handled = true; }
            else if (e.Key == Key.Escape) { flyout.Hide(); e.Handled = true; }
        };
        var title = new TextBlock { Text = "Tab name" };
        title.Classes.Add("fieldLabel");
        flyout.Content = new StackPanel
        {
            Spacing = 8,
            Children =
            {
                title,
                box,
                new StackPanel
                {
                    Orientation = Orientation.Horizontal, Spacing = 8, HorizontalAlignment = HorizontalAlignment.Right,
                    Children = { auto, save },
                },
            },
        };
        flyout.ShowAt(tab);
        Dispatcher.UIThread.Post(() => { box.Focus(); box.SelectAll(); }, DispatcherPriority.Input);
    }

    // ---- closed tabs, to reopen ----

    // The last tabs closed, newest last (Ctrl+Shift+T reopens them in turn). A further tab's inputs are kept while it is
    // on the list, so it comes back with them; they go when it falls off the end (and at the next start).
    private sealed record ClosedTab(string Tag, int InstanceId, int Index, bool Pinned, string? Name);
    private readonly List<ClosedTab> _closed = new();
    private const int MaxClosed = 10;

    private void Remember(ClosedTab closed)
    {
        _closed.Add(closed);
        while (_closed.Count > MaxClosed)
        {
            var gone = _closed[0];
            _closed.RemoveAt(0);
            if (gone.InstanceId > 0 && !Tabs.Any(t => t.InstanceId == gone.InstanceId))
                ToolStore.ForTab(gone.InstanceId).Clear();
        }
    }

    // The last tab closed comes back where it was, with its pin and name; a tool's first tab with its page as it was, a
    // further one with its inputs. One that is open again (a tool with one tab, opened since) is just shown.
    private void ReopenClosed()
    {
        while (_closed.Count > 0)
        {
            var c = _closed[^1];
            _closed.RemoveAt(_closed.Count - 1);
            if (ToolCatalog.Find(c.Tag) is not { } tool) continue;
            var open = Tabs.FirstOrDefault(t => t.Tool.Tag == c.Tag && (t.InstanceId == c.InstanceId || !tool.AllowsMany));
            if (open is not null)
            {
                MainTabs.SelectedItem = open;
                return;
            }
            var tab = MakeTab(tool, c.InstanceId);
            tab.CustomName = c.Name;
            Label(tab);
            tab.IsPinned = c.Pinned;
            int pinned = Tabs.Count(t => t.IsPinned);
            int at = c.Pinned ? Math.Min(c.Index, pinned) : Math.Clamp(c.Index, pinned, MainTabs.ItemCount);
            MainTabs.Items.Insert(at, tab);
            MainTabs.SelectedItem = tab;
            SaveTabs();
            MarkLauncher();
            return;
        }
    }

    private void RequestClose(NavTabItem tab) => RequestClose(new[] { tab }, tab);

    // Closing ends what the tabs run: while something runs, a confirmation on the tab comes first.
    private void RequestClose(IReadOnlyList<NavTabItem> tabs, NavTabItem anchor)
    {
        if (tabs.Count == 0) return;
        var busy = tabs.Where(t => t.ViewModel is IToolSession { IsBusy: true }).ToList();
        if (busy.Count == 0)
        {
            CloseTabs(tabs);
            return;
        }
        string text = busy.Count == 1
            ? busy[0].Tool.Title + " is running. Stop it and close" + (tabs.Count > 1 ? " the tabs?" : "?")
            : busy.Count + " tabs are running. Stop them and close?";
        var at = busy.Count == 1 && tabs.Count == 1 ? busy[0] : anchor;
        Confirm(at, text, "Stop and close", () => CloseTabs(tabs));
    }

    private void CloseTabs(IReadOnlyList<NavTabItem> closing)
    {
        var items = MainTabs.Items;
        var all = Tabs.ToList();
        if (Current is { } cur && closing.Contains(cur))
        {
            // the chosen tab goes: the next one that stays, else the nearest on its left, else none (the launcher)
            int at = all.IndexOf(cur);
            MainTabs.SelectedItem = all.Skip(at + 1).FirstOrDefault(t => !closing.Contains(t))
                                    ?? all.Take(at).LastOrDefault(t => !closing.Contains(t));
        }
        foreach (var tab in closing)
        {
            if (!items.Contains(tab)) continue;
            int index = items.IndexOf(tab);
            End(tab);
            items.Remove(tab);
            Remember(new ClosedTab(tab.Tool.Tag, tab.InstanceId, index, tab.IsPinned, tab.CustomName));
        }
        SaveTabs();
        MarkLauncher();
    }

    // A tab goes: what it runs stops. A further tab's view-model goes with it, its inputs stay while it can be reopened
    // (Remember); a first tab's stay (the tool's inputs for next time), and its page is kept for when the tool is opened
    // again.
    private void End(NavTabItem tab)
    {
        if (tab.SubjectWatch is { } watch) tab.Store.LastChanged -= watch;
        tab.ContextRequested -= OnTabContextRequested;
        tab.DoubleTapped -= OnTabDoubleTapped;
        tab.StateChanged -= OnTabStateChanged;
        var model = tab.ViewModel;
        try { (model as IToolSession)?.EndSession(); }
        catch (Exception ex) { CrashLog.Write("MainView.CloseTab", ex); }
        // the tab stops watching its view-model (a first tab's lives on in MainViewModel, and would keep the tab alive)
        tab.ViewModel = null;
        if (tab.InstanceId == 0)
        {
            if (tab.Content is Decorator host)
            {
                tab.Content = null;
                _mainHosts[tab.Tool.Tag] = host;
            }
            return;
        }
        if (model is not null)
        {
            _vm?.UntrackTool(model);
            (model as CurlViewModel)?.DetachLibrary();
        }
        tab.Content = null;
    }

    private void Confirm(Control anchor, string text, string action, Action run)
    {
        var flyout = new Flyout { Placement = PlacementMode.BottomEdgeAlignedLeft };
        var yes = new Button { Content = action };
        yes.Classes.Add("primary");
        var no = new Button { Content = "Cancel" };
        no.Classes.Add("secondary");
        yes.Click += (_, _) => { flyout.Hide(); run(); };
        no.Click += (_, _) => flyout.Hide();
        var message = new TextBlock { Text = text };
        message.Classes.Add("infoPoint");
        flyout.Content = new StackPanel
        {
            Spacing = 10,
            MaxWidth = 260,
            Children =
            {
                message,
                new StackPanel
                {
                    Orientation = Orientation.Horizontal, Spacing = 8, HorizontalAlignment = HorizontalAlignment.Right,
                    Children = { no, yes },
                },
            },
        };
        flyout.ShowAt(anchor);
        Dispatcher.UIThread.Post(() => yes.Focus(), DispatcherPriority.Input);
    }

    private void OnTabContextRequested(object? sender, ContextRequestedEventArgs e)
    {
        if (sender is not NavTabItem tab) return;
        e.Handled = true;
        // "Close other tabs" and "to the right" leave the pinned ones, as a browser does
        var all = Tabs.ToList();
        var others = all.Where(t => !ReferenceEquals(t, tab) && !t.IsPinned).ToList();
        var after = all.Skip(all.IndexOf(tab) + 1).Where(t => !t.IsPinned).ToList();
        var menu = new ContextMenu();
        menu.Items.Add(MenuEntry("Open a tool…", new KeyGesture(Key.T, Command), () => OpenLauncher()));
        if (tab.Tool is { AllowsMany: true }) menu.Items.Add(MenuEntry("Duplicate", null, () => Duplicate(tab)));
        menu.Items.Add(MenuEntry(tab.IsPinned ? "Unpin tab" : "Pin tab", null, () => SetPinned(tab, !tab.IsPinned)));
        menu.Items.Add(MenuEntry("Rename…", null, () => Rename(tab)));
        menu.Items.Add(new Separator());
        menu.Items.Add(MenuEntry("Close", new KeyGesture(Key.W, Command), () => RequestClose(tab)));
        var closeOthers = MenuEntry("Close other tabs", null, () => RequestClose(others, tab));
        closeOthers.IsEnabled = others.Count > 0;
        menu.Items.Add(closeOthers);
        var closeAfter = MenuEntry("Close tabs to the right", null, () => RequestClose(after, tab));
        closeAfter.IsEnabled = after.Count > 0;
        menu.Items.Add(closeAfter);
        menu.Items.Add(new Separator());
        var reopen = MenuEntry("Reopen closed tab", new KeyGesture(Key.T, Command | KeyModifiers.Shift), ReopenClosed);
        reopen.IsEnabled = _closed.Count > 0;
        menu.Items.Add(reopen);
        menu.Open(tab);
    }

    private static MenuItem MenuEntry(string header, KeyGesture? gesture, Action run)
    {
        var item = new MenuItem { Header = header, InputGesture = gesture };
        item.Click += (_, _) => run();
        return item;
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property != IsLauncherOpenProperty || !change.GetNewValue<bool>()) return;
        if (_pageMenu is null) LauncherFrame.Child = _pageMenu = MakeMenu(page: true);
        _pageMenu.Start(OpenTools());
        FocusLauncher();
    }

    // The shell's keys are watched on the window, not on this view: while nothing has the keyboard focus (a tool with no
    // field, just opened from the launcher; a restored tab at start, before a click) a key is raised on the window itself
    // and never passes through the view, and Ctrl+T, Ctrl+W and the rest did nothing.
    private TopLevel? _keysFrom;

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        _keysFrom = TopLevel.GetTopLevel(this);
        _keysFrom?.AddHandler(KeyDownEvent, OnShellKeyDown);
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _keysFrom?.RemoveHandler(KeyDownEvent, OnShellKeyDown);
        _keysFrom = null;
        base.OnDetachedFromVisualTree(e);
    }

    // Ctrl+T (⌘T) the launcher, Ctrl+Shift+T reopens the last one closed, Ctrl+W (⌘W) closes the chosen one, Ctrl+Tab /
    // Ctrl+Shift+Tab walk the tabs in bar order,
    // Ctrl+1 … Ctrl+8 (⌘1 …) go to that tab and Ctrl+9 to the last one, Ctrl+Shift+PageUp / PageDown move the chosen tab
    // one place left / right, as in a browser. They work from the launcher's drop-down too. Not inside the SSH
    // terminal, where a shell uses those keys (the terminal pane only: from the SSH tool's host, user and other fields
    // they work as anywhere).
    private void OnShellKeyDown(object? sender, KeyEventArgs e)
    {
        if (IsAboutOpen()) return;
        bool inTerminal = e.Source is Visual source
                          && source.FindAncestorOfType<SshView>(includeSelf: true) is { } ssh && ssh.IsTerminal(source);
        if (e.KeyModifiers == Command && e.Key == Key.T && !inTerminal)
        {
            OpenLauncher();
            e.Handled = true;
        }
        else if (e.KeyModifiers == (Command | KeyModifiers.Shift) && e.Key == Key.T && !inTerminal)
        {
            ReopenClosed();
            e.Handled = true;
        }
        else if (e.KeyModifiers == Command && e.Key == Key.W && !inTerminal)
        {
            if (Current is { } tab) RequestClose(tab);
            e.Handled = true;
        }
        else if (e.KeyModifiers == Command && e.Key is >= Key.D1 and <= Key.D9 && !inTerminal)
        {
            var tabs = Tabs.ToList();
            int at = e.Key == Key.D9 ? tabs.Count - 1 : e.Key - Key.D1;
            if (at < tabs.Count) MainTabs.SelectedItem = tabs[at];
            e.Handled = true;
        }
        else if (e.KeyModifiers == (Command | KeyModifiers.Shift) && e.Key is (Key.PageUp or Key.PageDown) && !inTerminal)
        {
            if (Current is { } tab) MoveTab(tab, MainTabs.Items.IndexOf(tab) + (e.Key == Key.PageUp ? -1 : 1));
            e.Handled = true;
        }
        else if (e.Key == Key.Tab && e.KeyModifiers.HasFlag(KeyModifiers.Control))
        {
            var tabs = Tabs.ToList();
            if (tabs.Count < 2) return;
            int at = Current is { } cur ? tabs.IndexOf(cur) : -1;
            int step = e.KeyModifiers.HasFlag(KeyModifiers.Shift) ? -1 : 1;
            MainTabs.SelectedItem = tabs[((at < 0 ? 0 : at + step) % tabs.Count + tabs.Count) % tabs.Count];
            e.Handled = true;
        }
    }

    private bool IsAboutOpen() => DataContext is MainViewModel { IsAboutOpen: true };

    // ---- launcher ----

    // the drop-down's menu, and what its frame adds (10 and a hairline on each side)
    private const double LauncherWidth = 620, LauncherFrameWidth = 22;

    private Button? _plus;
    private ToolMenu? _dropMenu, _pageMenu;    // the drop-down's menu and the page's, each made the first time it shows
    private Flyout? _drop;
    private IInputElement? _keysBeforePress;   // what had the keyboard focus before a press on the +
    private IInputElement? _focusBefore;       // ... and before the launcher dropped down

    private IInputElement? Focused => TopLevel.GetTopLevel(this)?.FocusManager?.GetFocusedElement();

    private ToolMenu MakeMenu(bool page)
    {
        var menu = new ToolMenu { IsPage = page };
        menu.Picked += pick => OpenFromLauncher(pick.Tool, pick.NewTab, pick.Target);
        return menu;
    }

    // The + and Ctrl+T: the launcher drops down under the +, over the page, which stays as it is. The same again, Escape or
    // a click elsewhere closes it, and the keyboard goes back to what had it (the one given, else the one that has it
    // now). With no tab chosen the launcher is the page already, and its box takes the keyboard.
    private void OpenLauncher(IInputElement? keys = null)
    {
        if (IsLauncherOpen)
        {
            FocusLauncher();
            return;
        }
        if (_drop is { IsOpen: true })
        {
            _drop.Hide();
            return;
        }
        if (_topBar is not { } bar || _plus is not { } plus) return;
        if (_drop is null)
        {
            _dropMenu = MakeMenu(page: false);
            // a key pressed in a flyout doesn't come up to the window: the shell's own are watched here as well
            _dropMenu.AddHandler(KeyDownEvent, OnShellKeyDown);
            // it hangs from the bar, not from the +, so that closing it doesn't leave the focus on that button
            _drop = new Flyout { Content = _dropMenu, Placement = PlacementMode.BottomEdgeAlignedLeft, VerticalOffset = 3 };
            _drop.FlyoutPresenterClasses.Add("launcher");
            _drop.Opened += (_, _) =>
            {
                plus.Classes.Add("down");
                Dispatcher.UIThread.Post(_dropMenu.FocusBox, DispatcherPriority.Input);
            };
            _drop.Closed += (_, _) =>
            {
                plus.Classes.Remove("down");
                GiveKeysBack();
            };
        }
        _focusBefore = keys ?? Focused;
        _dropMenu!.Start(OpenTools());
        // its edge a little before the +'s, but always inside the window: further left, and narrower, where it has to be
        const double edge = 8;
        double room = bar.Bounds.Width - 2 * edge - LauncherFrameWidth;
        _dropMenu.Width = Math.Min(LauncherWidth, room);
        double at = (plus.TranslatePoint(default, bar)?.X ?? 0) - edge;
        _drop.HorizontalOffset = Math.Max(edge, Math.Min(at, edge + room - _dropMenu.Width));
        _drop.ShowAt(bar);
    }

    // The drop-down went without a pick: the field, or the SSH terminal, that had the keys gets them again, if it still
    // shows (a tab chosen by its key, Ctrl+2, closes the launcher too).
    private void GiveKeysBack()
    {
        var before = _focusBefore;
        _focusBefore = null;
        if (before is null) return;
        Dispatcher.UIThread.Post(() =>
        {
            if (before is InputElement { IsEffectivelyVisible: true } && !IsAboutOpen()) before.Focus();
        }, DispatcherPriority.Input);
    }

    // With the launcher as the page its box takes the keys, so typing finds a tool at once. Posted, like the About box's
    // focus: after the page is laid out.
    private void FocusLauncher()
    {
        if (!IsLauncherOpen) return;
        Dispatcher.UIThread.Post(() =>
        {
            if (IsLauncherOpen && !IsAboutOpen()) _pageMenu?.FocusBox();
        }, DispatcherPriority.Background);
    }

    // The tools that have a tab say so in the launcher, in the one that shows (the other is told as it comes up).
    private void MarkLauncher()
    {
        var menu = IsLauncherOpen ? _pageMenu : _drop is { IsOpen: true } ? _dropMenu : null;
        menu?.ShowOpen(OpenTools());
    }

    // How many tabs each open tool has, and what runs in them: the most pressing (down, then waiting, then running).
    private Dictionary<string, (ToolState State, int Tabs)> OpenTools()
    {
        var open = new Dictionary<string, (ToolState State, int Tabs)>(StringComparer.Ordinal);
        foreach (var tab in Tabs)
        {
            open.TryGetValue(tab.Tool.Tag, out var seen);
            open[tab.Tool.Tag] = (seen.Tabs > 0 && seen.State > tab.State ? seen.State : tab.State, seen.Tabs + 1);
        }
        return open;
    }

    // ---- pages ----

    // The MainViewModel arrives after InitializeComponent (App sets it on the window), so the restored tab had no
    // view-model to build its tool from yet: build it now.
    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (_vm is not null)
        {
            _vm.ToolRequested -= OnToolRequested;
            _vm.PropertyChanged -= OnModelChanged;
        }
        _vm = DataContext as MainViewModel;
        if (_vm is null) return;
        _vm.ToolRequested += OnToolRequested;
        _vm.PropertyChanged += OnModelChanged;
        if (Current is { } tab) BuildPage(tab, _vm);
    }

    // A tool handed another one something (an address to look up), or one started by itself.
    private void OnToolRequested(ToolRequest request)
    {
        if (ToolCatalog.Find(request.Tag) is not { } tool) return;
        if (request.Background) ShowStarted(tool);
        else ShowTool(tool, request.Apply);
    }

    // The chosen tab's page (built on its first visit, with per-tab live data refreshed on the way in), or the launcher.
    private void OnTabSelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        // SelectionChanged is routed: ignore events bubbling up from a page's own ComboBox / TabControl.
        if (!ReferenceEquals(e.Source, MainTabs)) return;
        if (!_restored) return;   // RestoreTabs sets the first selection itself

        var tab = Current;
        _drop?.Hide();   // a tab chosen by its key while the launcher is down
        IsLauncherOpen = tab is null;
        SaveTabs();
        if (tab is null) return;
        tab.LastUsed = ++_useCounter;
        if (_vm is null) return;
        BuildPage(tab, _vm);
        ToolViews.RefreshAfterRender(_vm, tab.Tool.Tag, "MainView.TabRefresh", tab.ViewModel, tab.SaveKey);
        (tab.ViewModel as CurlViewModel)?.MarkCurrentSaved();
    }

    private void BuildPage(NavTabItem tab, MainViewModel vm)
    {
        if (tab.Content is not Decorator host) return;
        var tool = tab.Tool;
        if (host.Child is null)
        {
            if (tool.Tag == "DATA")
            {
                host.Child = DataPage(vm);
            }
            else
            {
                ToolViews.Fill(host, tool.Tag, vm, tab.InstanceId == 0 ? null : tab.Store);
                if (tab.InstanceId > 0 && ToolViews.ViewIn(host)?.DataContext is { } model) vm.TrackTool(model);
            }
        }
        if (tool.Tag != "DATA") tab.ViewModel ??= ToolViews.ViewIn(host)?.DataContext;
    }

    // History & Backup: two pages under one tab. History is built with the tab, Backup the first time it is shown (only
    // then is its host in the visual tree).
    private static Control DataPage(MainViewModel vm)
    {
        var history = new Decorator();
        var backup = new Decorator();
        backup.AttachedToVisualTree += (_, _) => ToolViews.Fill(backup, "BACKUP", vm);
        var pages = new TabControl { Padding = new Thickness(0) };
        pages.Items.Add(new TabItem { Header = "History", Content = history });
        pages.Items.Add(new TabItem { Header = "Backup", Content = backup });
        ToolViews.Fill(history, "HISTORY", vm);
        return pages;
    }
}

/// <summary>
/// Builds each tool's view + view-model on first visit, for both shells (desktop tabs and mobile
/// drawer). Declaring the views inline made XAML build all 17 tool view trees at startup (String Lab,
/// the scanner, cURL's WebView host…) plus the inline Telegram VM, just to show the first tool, and it
/// left the MainViewModel <c>??=</c> getters one binding away from running every VM constructor (the
/// Network tab's four table scans, three synchronous NIC enumerations…). Now a tool costs nothing until
/// it is opened, and its VM is created by the lazy getter at that moment.
///
/// <para>Each shell hosts a tool in an empty <see cref="Decorator"/> that stays that tab's / page's
/// content. Once filled, the host keeps the same view instance (and the view keeps its view-model), so
/// switching away never resets a running ping, scan, monitor or server, or any half-typed input.
/// Deliberately not a DataTemplate: a templated presenter re-creates the view on every switch (losing
/// view state and cURL's native WebView).</para>
///
/// <para>A tool's further desktop tabs (a second Ping …) get a view-model of their own, made with the tab's
/// <see cref="ToolStore"/> so that it keeps its own settings.</para>
/// </summary>
internal static class ToolViews
{
    /// <summary>
    /// The per-visit refresh of live data, for both shells. History (cheap, skipped when nothing changed) is reloaded
    /// before the page shows. The others enumerate the network interfaces on the UI thread — tens of ms each with many
    /// (virtual) adapters, and Web Server does it two or three times — so they run once the switched-to page has been
    /// laid out and drawn (Background is below layout / render): the page appears at once, its address lists follow.
    /// <paramref name="toolVM"/>: the tab's own view-model (a further cURL tab); <paramref name="key"/>: the tab, for
    /// the address lists' age (each tab lists its own).
    /// </summary>
    public static void RefreshAfterRender(MainViewModel vm, string tool, string where, object? toolVM = null, string? key = null)
    {
        if (tool == "DATA")   // merged HISTORY + BACKUP tab
        {
            Run(vm, tool, where, toolVM);
            return;
        }
        if (tool is "CURL" or "WEB SERVER" or "PROXY" && AddressesMayHaveChanged(key ?? tool))
            Avalonia.Threading.Dispatcher.UIThread.Post(() => Run(vm, tool, where, toolVM), Avalonia.Threading.DispatcherPriority.Background);

        static void Run(MainViewModel vm, string tool, string where, object? toolVM)
        {
            // Guarded like Fill: a VM getter that failed to construct there throws again here.
            try
            {
                switch (tool)
                {
                    case "CURL": (toolVM as CurlViewModel ?? vm.CurlVM).RefreshInterfaces(); break;
                    case "DATA": vm.HistoryVM.Reload(); break;
                    case "WEB SERVER": vm.WebServerVM.RefreshAddressesCommand.Execute(null); break;
                    case "PROXY": vm.ProxyVM.RefreshAddressesCommand.Execute(null); break;
                }
            }
            catch (Exception ex) { CrashLog.Write(where, ex); }
        }
    }

    // Switching back and forth between tools listed the adapters again on every visit (a hitch right after the page drew).
    // A tool's addresses are listed again when the network changed since its last listing (the system's address-changed
    // event), and in any case after AddressesMaxAge: where that event doesn't come, a list is never older than that.
    private static readonly TimeSpan AddressesMaxAge = TimeSpan.FromSeconds(30);
    private static int s_netEpoch;
    private static bool s_netHooked;
    private static readonly Dictionary<string, (int Epoch, long At)> s_listed = new();

    private static bool AddressesMayHaveChanged(string key)
    {
        if (!s_netHooked)
        {
            s_netHooked = true;
            try { System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged += (_, _) => Interlocked.Increment(ref s_netEpoch); }
            catch { /* not on this platform: the age rule alone */ }
        }
        int epoch = Volatile.Read(ref s_netEpoch);
        long now = Environment.TickCount64;
        if (s_listed.TryGetValue(key, out var last) && last.Epoch == epoch && now - last.At < (long)AddressesMaxAge.TotalMilliseconds)
            return false;
        s_listed[key] = (epoch, now);
        return true;
    }

    /// <summary>Builds the tool's view in an empty host: with the tool's main view-model, or, for a further desktop tab
    /// (<paramref name="store"/>), a view-model of its own.</summary>
    public static void Fill(Decorator host, string tool, MainViewModel vm, ToolStore? store = null)
    {
        if (host.Child is not null) return;
        try
        {
            var view = store is null || store.IsMain ? Create(tool, vm) : CreateFor(tool, vm, store);
            host.Child = view is not null && AppPlatform.IsMobile ? PhonePage(view) : view;
        }
        catch (Exception ex)
        {
            // A throwing view-model constructor used to surface as a binding error on a blank page;
            // keep it contained to that tool instead of letting it escape a SelectionChanged handler.
            CrashLog.Write($"ToolViews.Create({tool})", ex);
            var error = new TextBlock
            {
                Text = $"{tool} failed to load: {ex.Message}",
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(16),
            };
            // the design token (Styles/Tokens.axaml), following light / dark switches
            error.Bind(TextBlock.ForegroundProperty, error.GetResourceObservable("Danger"));
            host.Child = error;
        }
    }

    // A phone page is laid out at the screen's height, but never below this: in landscape, or with the keyboard over half
    // the screen, a page squeezed into what was left clipped its lower fields and buttons out of reach. Below it the page
    // scrolls as a whole (the shell brings the focused box above the keyboard); from it up the page is exactly the screen,
    // laid out as before. A tool that already scrolls as a whole is left as it is.
    private const double PhoneMinHeight = 600;

    private static Control PhonePage(Control view)
    {
        // a page that scrolls as a whole already, and cURL, whose web preview is a native view (a scroller can't clip one)
        if (view is UserControl { Content: ScrollViewer } or CurlView) return view;
        var frame = new Decorator { Child = view, Height = PhoneMinHeight };
        var page = new ScrollViewer
        {
            Content = frame,
            HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled,
            VerticalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Auto,
        };
        page.Classes.Add(PhonePageClass);
        page.PropertyChanged += (_, e) =>
        {
            if (e.Property == ScrollViewer.ViewportProperty)
                frame.Height = Math.Max(PhoneMinHeight, page.Viewport.Height);
        };
        return page;
    }

    private const string PhonePageClass = "phonePage";

    /// <summary>The tool view a page host holds (on a phone it sits inside the page's scroller).</summary>
    public static Control? ViewIn(Decorator host)
        => host.Child is ScrollViewer { Content: Decorator { Child: Control view } } page && page.Classes.Contains(PhonePageClass)
            ? view : host.Child;

    // Keyed by the nav Tag shared by both shells. The VMs come from MainViewModel's lazy getters (the one
    // source of VMs); TELEGRAM BOT, SPEED TEST, TLS and SOCKET have no slot there and own their VM (the view,
    // kept by its host for the session, keeps it alive): they save each change at once (Telegram's debounced save is
    // flushed through TgViewModel.FlushAll), so MainViewModel.FlushPersistence has nothing of theirs to write.
    private static Control? Create(string tool, MainViewModel vm) => tool switch
    {
        "PING" => new PingView { DataContext = vm.PingVM },
        "DOCTOR" => new DoctorView { DataContext = vm.DoctorVM },
        "DNS" => new DnsView { DataContext = vm.DnsVM },
        "CURL" => new CurlView { DataContext = vm.CurlVM },
        "IP INFO" => new IpInfoView { DataContext = vm.IpInfoVM },
        "CHECK-HOST" => new CheckHostView { DataContext = vm.CheckHostVM },
        "CLOUDFLARE" => new CloudflareView { DataContext = vm.CloudflareVM },
        "HETZNER" => new HetznerView { DataContext = vm.HetznerVM },
        "DIGITALOCEAN" => new DigitalOceanView { DataContext = vm.DigitalOceanVM },
        "SCANNER" => new PortScannerView { DataContext = vm.PortScannerVM },
        "WEB SERVER" => new WebServerView { DataContext = vm.WebServerVM },
        "PROXY" => new ProxyView { DataContext = vm.ProxyVM },
        "NETWORK" => new NetworkInfoView { DataContext = vm.NetworkVM },
        "CAPTURE" => new CaptureView { DataContext = new CaptureViewModel() },
        "DEVICE" => new DeviceView { DataContext = new DeviceViewModel(vm.CurrentVersion) },
        "MONITOR" => new MonitorView { DataContext = vm.MonitorVM },
        "SSH" => new SshView { DataContext = vm.SshVM },
        "TELEGRAM BOT" => new TgView { DataContext = new TgViewModel() },
        "SPEED TEST" => new SpeedTestView { DataContext = new SpeedTestViewModel() },
        "TLS" => new TlsView { DataContext = new TlsViewModel() },
        "SOCKET" => new SocketView { DataContext = new SocketViewModel() },
        "STRING LAB" => new StringLabView { DataContext = vm.StringTool },
        "NOTES" => new NoteView { DataContext = vm.NoteVM },
        "HISTORY" => new HistoryView { DataContext = vm.HistoryVM },
        "BACKUP" => new BackupView { DataContext = vm.BackupVM },
        _ => null,
    };

    // A further tab of a tool that runs in several (ToolInfo.AllowsMany): its own view-model, made with the tab's store
    // (each view-model takes ToolStore.Current when it is made), and its own view.
    private static Control? CreateFor(string tool, MainViewModel vm, ToolStore store)
    {
        object? model = ToolStore.Construct<object?>(store, () => tool switch
        {
            "PING" => new PingViewModel(vm),
            "DOCTOR" => new DoctorViewModel(),
            "DNS" => new DnsViewModel(vm),
            "CURL" => new CurlViewModel(),
            "IP INFO" => new IpInfoViewModel(),
            "CHECK-HOST" => new CheckHostViewModel(),
            "SCANNER" => new PortScannerViewModel(),
            "SSH" => new SshViewModel(),
            "TELEGRAM BOT" => new TgViewModel(),
            "TLS" => new TlsViewModel(),
            "SOCKET" => new SocketViewModel(),
            "STRING LAB" => new StringLabViewModel(),
            _ => null,
        });
        return model switch
        {
            PingViewModel m => new PingView { DataContext = m },
            DoctorViewModel m => new DoctorView { DataContext = m },
            DnsViewModel m => new DnsView { DataContext = m },
            CurlViewModel m => new CurlView { DataContext = m },
            IpInfoViewModel m => new IpInfoView { DataContext = m },
            CheckHostViewModel m => new CheckHostView { DataContext = m },
            PortScannerViewModel m => new PortScannerView { DataContext = m },
            SshViewModel m => new SshView { DataContext = m },
            TgViewModel m => new TgView { DataContext = m },
            TlsViewModel m => new TlsView { DataContext = m },
            SocketViewModel m => new SocketView { DataContext = m },
            StringLabViewModel m => new StringLabView { DataContext = m },
            _ => Create(tool, vm),   // a tool with one tab: its usual view
        };
    }
}
