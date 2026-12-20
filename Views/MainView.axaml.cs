using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Chrome;
using Avalonia.Controls.Documents;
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
/// The desktop shell: a top bar of tabs, as in a browser, over the chosen tab's page. A tab is one tool, or a new tab,
/// which shows the launcher: every tool as a card with what it does, and a (!) for the details. A tool that makes sense
/// twice (Ping, DNS, cURL, SSH …, <see cref="ToolInfo.AllowsMany"/>) opens in as many tabs as you like, each with its own
/// inputs (<see cref="ToolStore"/>); the others have one tab, and opening them again goes there. Closing a tab ends what
/// runs in it (asking first while something runs). The open tabs come back at the next start, each with its inputs,
/// nothing running.
/// </summary>
public partial class MainView : UserControl
{
    public static readonly StyledProperty<bool> IsLauncherOpenProperty =
        AvaloniaProperty.Register<MainView, bool>(nameof(IsLauncherOpen));

    /// <summary>The launcher is showing: the chosen tab is a new tab.</summary>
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

    // Cmd on macOS, Ctrl elsewhere: new tab, close tab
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
                plus.Click += (_, _) => NewTab();
                ToolTip.SetTip(plus, "New tab (" + (Command == KeyModifiers.Meta ? "⌘T" : "Ctrl+T") + ")");
            }
            if (e.NameScope.Find<Panel>("PART_TopBar") is { } bar)
            {
                _topBar = bar;
                bar.SizeChanged += (_, _) => FitLauncher();
            }
        };
        // (the shell's own keys are watched on the window: OnAttachedToVisualTree)
        // The search box: Enter, Escape and Down are its own before they are the text box's (Tunnel). The cards' arrow keys
        // and typing are watched on their panel, inside the scroller (which takes the arrows for itself otherwise).
        LauncherSearch.AddHandler(KeyDownEvent, OnSearchKeyDown, RoutingStrategies.Tunnel);
        LauncherSearch.PropertyChanged += (_, e) => { if (e.Property == TextBox.TextProperty) FilterLauncher(); };
        LauncherStack.AddHandler(KeyDownEvent, OnCardKeyDown);
        LauncherStack.AddHandler(TextInputEvent, OnCardTextInput);
        RestoreTabs();
        LauncherScroll.SizeChanged += (_, _) => LayoutLauncher();
        Loaded += async (s, e) =>
        {
            if (_strip is null && MainTabs.ItemsPanelRoot is TabStripPanel strip)
            {
                _strip = strip;
                strip.Reordered += (dragged, at) => { if (dragged is NavTabItem tab) MoveTab(tab, at); };
            }
            ApplyTabSize(MainViewModel.SavedTabSize());   // the window's title bar too, now that there is one
            FitCaptionSpace();
            FocusSearch();
            if (DataContext is MainViewModel vm)
            {
                await vm.CheckForUpdatesIfStale();
            }
        };
    }

    // The caption buttons are drawn by Avalonia over the end of the bar, each marked with its role (as tall as the bar,
    // in one row with About: MainWindow, the CaptionButton* keys). With no maximize (MainWindow),
    // the full-screen one is only a greyed-out button, so it goes; the bar then keeps exactly the width the others take,
    // whatever the theme or scale, and 2 more, the gap the caption buttons have between them, so the row runs on evenly
    // from About. None found (macOS's native traffic lights, a headless run): the defaults stay.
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
            if (role == WindowDecorationsElementRole.FullScreenButton && !window.CanMaximize && v is Control fullScreen)
            {
                hid |= fullScreen.IsVisible;
                fullScreen.IsVisible = false;   // its stack is right-aligned: the others keep their places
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

    private NavTabItem MakeTab(ToolInfo? tool, int instanceId)
    {
        var store = tool is null ? null : ToolStore.ForTab(instanceId);
        var tab = new NavTabItem(tool, instanceId, store) { Glyph = Glyph(tool?.IconKey ?? "IcoTools") };
        if (tool is not null && instanceId == 0 && _mainHosts.Remove(tool.Tag, out var host)) tab.Content = host;
        if (tool?.SubjectKey is { } key && store is not null)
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

    // what runs in a tab changed: the launcher's dot for its tool follows
    private void OnTabStateChanged(object? sender, EventArgs e) => MarkLauncher();

    // "Ping", or "Ping · 1.1.1.1" once it has worked on something; the tooltip says it in full.
    private static void Label(NavTabItem tab)
    {
        if (tab.Tool is not { } tool)
        {
            tab.Header = "New tab";
            tab.Tip = "Pick a tool";
            AutomationProperties.SetName(tab, "New tab");
            return;
        }
        string? subject = tool.SubjectKey is { } key ? tab.Store?.PeekLast(key) : null;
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
        foreach (var entry in (profile.GetSetting(TabsKey) ?? "").Split('|', StringSplitOptions.RemoveEmptyEntries))
        {
            if (entry == NavTabItem.NewTabKey) { MainTabs.Items.Add(MakeTab(null, 0)); continue; }
            if (!seen.Add(entry)) continue;
            int hash = entry.IndexOf('#');
            if (ToolCatalog.Find(hash < 0 ? entry : entry[..hash]) is not { } tool) continue;
            int id = 0;
            if (hash >= 0 && (!tool.AllowsMany
                              || !int.TryParse(entry.AsSpan(hash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out id)
                              || id <= 0))
                continue;
            MainTabs.Items.Add(MakeTab(tool, id));
            _nextInstance = Math.Max(_nextInstance, id + 1);
        }
        // the copies of tabs that aren't open any more (a crash between closing one and saving the list, a closed tab
        // that could have been reopened)
        ToolStore.RemoveOrphans(Tabs.Where(t => t.InstanceId > 0).Select(t => t.InstanceId).ToList());
        if (MainTabs.ItemCount == 0) MainTabs.Items.Add(MakeTab(null, 0));

        // the names given to tabs, and the pinned ones: first, in their order
        var names = ReadNames(profile.GetSetting(NamesKey));
        var pinned = new HashSet<string>((profile.GetSetting(PinnedKey) ?? "").Split('|', StringSplitOptions.RemoveEmptyEntries),
                                         StringComparer.Ordinal);
        foreach (var tab in Tabs)
        {
            if (tab.IsNewTab) continue;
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

        var tabs = Tabs.ToList();
        string? chosen = profile.GetSetting(TabKey);
        var pick = int.TryParse(chosen, NumberStyles.None, CultureInfo.InvariantCulture, out int at) && at < tabs.Count
            ? tabs[at]
            : tabs.FirstOrDefault(t => t.SaveKey == chosen) ?? tabs[0];   // an earlier build saved the tool's tag
        pick.LastUsed = ++_useCounter;
        MainTabs.SelectedItem = pick;   // its page is built once the view-model is here (OnDataContextChanged)
        IsLauncherOpen = pick.IsNewTab;
        _restored = true;
    }

    private void SaveTabs()
    {
        if (!_restored) return;
        var tabs = Tabs.ToList();
        string list = string.Join('|', tabs.Select(t => t.SaveKey));
        string chosen = Math.Max(0, Current is { } cur ? tabs.IndexOf(cur) : 0).ToString(CultureInfo.InvariantCulture);
        string pins = string.Join('|', tabs.Where(t => t.IsPinned && !t.IsNewTab).Select(t => t.SaveKey));
        string names = WriteNames(tabs.Where(t => !t.IsNewTab && t.CustomName is not null).Select(t => (t.SaveKey, t.CustomName!)));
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

    private void NewTab()
    {
        var tab = MakeTab(null, 0);
        MainTabs.Items.Add(tab);
        MainTabs.SelectedItem = tab;
    }

    /// <summary>Opens a tool as a hand-off or a script does: its most recently used tab, or a new one.</summary>
    public void OpenTool(string tag)
    {
        if (ToolCatalog.Find(tag) is { } tool) ShowTool(tool, null);
    }

    // A tile on the board: the tool opens in the new tab it was picked in, ready to type in. It goes to its open tab when
    // it has one, so a second pick doesn't quietly pile up tabs; with Ctrl (Cmd) held it opens another. A target typed on
    // the board goes with it, into the box it belongs in.
    private void OpenFromLauncher(ToolInfo tool, bool newTab = false)
    {
        RecordRecent(tool);
        var tab = TabFor(tool, reuseOpen: !newTab);
        Place(tab, Current is { IsNewTab: true } blank ? blank : null);
        HandTarget(tool, tab);
        LauncherSearch.Text = string.Empty;   // the next new tab opens on a clean board
        FocusPage(tab);
    }

    // What the board's box held goes into the tool's own box where it can use it (ToolTarget, IToolTarget): Ping opens on
    // the host, cURL on the URL, the scanner on the range. Nothing is run: the tool is left ready, as a pick always was.
    private void HandTarget(ToolInfo tool, NavTabItem tab)
    {
        if (!_target.IsAddress || _vm is null || _target.Verb(tool.Tag) is null) return;
        BuildPage(tab, _vm);
        if (tab.ViewModel is IToolTarget takes) takes.TakeTarget(_target.For(tool.Tag));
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
        Place(tab, Current is { IsNewTab: true } blank ? blank : null);
        if (apply is null || _vm is null) return;
        BuildPage(tab, _vm);
        if (tab.ViewModel is { } model) apply(model);
    }

    // The tab a tool opens in: its first tab when that isn't open; else the open one (a hand-off, or a tool with one tab);
    // else a further tab, starting with its main input empty.
    private NavTabItem TabFor(ToolInfo tool, bool reuseOpen)
    {
        var open = Tabs.Where(t => t.Tool?.Tag == tool.Tag).ToList();
        if (open.Count > 0 && (reuseOpen || !tool.AllowsMany)) return open.MaxBy(t => t.LastUsed)!;
        if (!open.Any(t => t.InstanceId == 0)) return MakeTab(tool, 0);
        var tab = MakeTab(tool, _nextInstance++);
        if (tool.SubjectKey is { } key) tab.Store!.StartFresh(key);
        Label(tab);
        return tab;
    }

    // Shows a tab: one in the bar already is chosen; a new one takes the place of the new tab it was picked from, or goes
    // after the chosen tab (at the end when not chosen). The new tab it was picked from goes either way.
    private void Place(NavTabItem tab, NavTabItem? replacing, bool select = true)
    {
        var items = MainTabs.Items;
        if (!items.Contains(tab))
        {
            int at = replacing is not null ? items.IndexOf(replacing)
                   : select && Current is { } cur ? items.IndexOf(cur) + 1
                   : items.Count;
            items.Insert(Math.Clamp(at, 0, items.Count), tab);
        }
        if (select) MainTabs.SelectedItem = tab;
        if (replacing is not null && !ReferenceEquals(replacing, tab)) items.Remove(replacing);
        SaveTabs();
        MarkLauncher();
    }

    // A tool started by itself (the Monitor at launch) gets a tab if it has none: closing that tab is how it stops. The tab
    // goes at the end, not chosen (its dot says it runs): the app still opens on the page it would have, the tools to
    // pick from when no tabs were saved.
    private void ShowStarted(ToolInfo tool)
    {
        if (Tabs.Any(t => t.Tool?.Tag == tool.Tag)) return;
        var tab = MakeTab(tool, 0);
        tab.ViewModel = _vm?.MainTool(tool.Tag);   // it runs already: closing the tab asks first
        Place(tab, null, select: false);
    }

    private void Duplicate(NavTabItem source)
    {
        if (source.Tool is not { AllowsMany: true } tool || source.Store is null) return;
        // what the source has typed but not yet written goes into the copy too
        try { (source.ViewModel as IPendingSave)?.FlushPendingSave(); }
        catch (Exception ex) { CrashLog.Write("MainView.Duplicate", ex); }
        var tab = MakeTab(tool, _nextInstance++);
        tab.Store!.CopyFrom(source.Store, tool.SubjectKey);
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
        if (tab.IsNewTab || tab.IsPinned == pinned) return;
        int before = Tabs.Count(t => t.IsPinned);
        tab.IsPinned = pinned;
        MoveTab(tab, pinned ? before : before - 1);
        SaveTabs();
    }

    // ---- a name of its own ----

    // A double click on a tab (not on its close button) renames it.
    private void OnTabDoubleTapped(object? sender, TappedEventArgs e)
    {
        if (sender is not NavTabItem tab || tab.IsNewTab) return;
        for (var v = e.Source as Visual; v is not null && !ReferenceEquals(v, tab); v = v.GetVisualParent())
            if (v is Button) return;
        e.Handled = true;
        Rename(tab);
    }

    // A box under the tab with its name: Enter (or Rename) keeps what is typed, Automatic (or an empty box) goes back to
    // the tool's own label, Escape leaves it as it was.
    private void Rename(NavTabItem tab)
    {
        if (tab.IsNewTab) return;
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
            var open = Tabs.FirstOrDefault(t => t.Tool?.Tag == c.Tag && (t.InstanceId == c.InstanceId || !tool.AllowsMany));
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
            ? busy[0].Tool!.Title + " is running. Stop it and close" + (tabs.Count > 1 ? " the tabs?" : "?")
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
            // the chosen tab goes: the next one that stays, else the nearest on its left, else a new tab
            int at = all.IndexOf(cur);
            var next = all.Skip(at + 1).FirstOrDefault(t => !closing.Contains(t))
                       ?? all.Take(at).LastOrDefault(t => !closing.Contains(t));
            if (next is null)
            {
                next = MakeTab(null, 0);
                items.Add(next);
            }
            MainTabs.SelectedItem = next;
        }
        foreach (var tab in closing)
        {
            if (!items.Contains(tab)) continue;
            int index = items.IndexOf(tab);
            End(tab);
            items.Remove(tab);
            if (tab.Tool is { } tool) Remember(new ClosedTab(tool.Tag, tab.InstanceId, index, tab.IsPinned, tab.CustomName));
        }
        SaveTabs();
        MarkLauncher();
    }

    // A tab goes: what it runs stops. A further tab's view-model goes with it, its inputs stay while it can be reopened
    // (Remember); a first tab's stay (the tool's inputs for next time), and its page is kept for when the tool is opened
    // again.
    private void End(NavTabItem tab)
    {
        if (tab.SubjectWatch is { } watch && tab.Store is { } store) store.LastChanged -= watch;
        tab.ContextRequested -= OnTabContextRequested;
        tab.DoubleTapped -= OnTabDoubleTapped;
        tab.StateChanged -= OnTabStateChanged;
        var model = tab.ViewModel;
        try { (model as IToolSession)?.EndSession(); }
        catch (Exception ex) { CrashLog.Write("MainView.CloseTab", ex); }
        // the tab stops watching its view-model (a first tab's lives on in MainViewModel, and would keep the tab alive)
        tab.ViewModel = null;
        if (tab.Tool is not { } tool) return;
        if (tab.InstanceId == 0)
        {
            if (tab.Content is Decorator host)
            {
                tab.Content = null;
                _mainHosts[tool.Tag] = host;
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
        menu.Items.Add(MenuEntry("New tab", new KeyGesture(Key.T, Command), NewTab));
        if (tab.Tool is { AllowsMany: true }) menu.Items.Add(MenuEntry("Duplicate", null, () => Duplicate(tab)));
        if (!tab.IsNewTab)
        {
            menu.Items.Add(MenuEntry(tab.IsPinned ? "Unpin tab" : "Pin tab", null, () => SetPinned(tab, !tab.IsPinned)));
            menu.Items.Add(MenuEntry("Rename…", null, () => Rename(tab)));
        }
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
        BuildLauncher();
        MarkLauncher();
        LauncherSearch.Text = string.Empty;   // a new tab starts with every tool showing
        FocusSearch();
    }

    // The shell's keys are watched on the window, not on this view: while nothing has the keyboard focus (a tool just
    // opened from the launcher, whose card went with it; a restored tab at start, before a click) a key is raised on the
    // window itself and never passes through the view, and Ctrl+T, Ctrl+W and the rest did nothing.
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

    // Ctrl+T (⌘T) a new tab, Ctrl+Shift+T reopens the last one closed, Ctrl+W (⌘W) closes the chosen one, Ctrl+Tab /
    // Ctrl+Shift+Tab walk the tabs in bar order,
    // Ctrl+1 … Ctrl+8 (⌘1 …) go to that tab and Ctrl+9 to the last one, Ctrl+Shift+PageUp / PageDown move the chosen tab
    // one place left / right, as in a browser; Escape on a new tab goes back to the tab before it. Not inside the SSH
    // terminal, where a shell uses those keys (the terminal pane only: from the SSH tool's host, user and other fields
    // they work as anywhere).
    private void OnShellKeyDown(object? sender, KeyEventArgs e)
    {
        if (IsAboutOpen()) return;
        bool inTerminal = e.Source is Visual source
                          && source.FindAncestorOfType<SshView>(includeSelf: true) is { } ssh && ssh.IsTerminal(source);
        if (e.Key == Key.Escape && Current is { IsNewTab: true } blank && MainTabs.ItemCount > 1)
        {
            var back = Tabs.Where(t => !ReferenceEquals(t, blank)).MaxBy(t => t.LastUsed);
            MainTabs.SelectedItem = back;
            MainTabs.Items.Remove(blank);
            SaveTabs();
            e.Handled = true;
        }
        else if (e.KeyModifiers == Command && e.Key == Key.T && !inTerminal)
        {
            NewTab();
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

    // profile keys: the tools pinned to the top of the launcher and the ones opened last, both '|'-separated tags
    private const string LauncherPinsKey = "launcher.pinned", LauncherRecentKey = "launcher.recent";

    /// <summary>One tile on the board: the tool it opens, the pieces of it that change as the box is typed in (the name
    /// carries the found words, the line under it what the tool would do with a target, the key cap what Alt opens) and
    /// the pill that says it has a tab.</summary>
    private sealed record LaunchCard(ToolInfo Tool, Panel Tile, Button Card, TextBlock Name, TextBlock Verb,
                                     Border KeyCap, TextBlock KeyText, TextBlock OpenText);

    private readonly List<LaunchCard> _tiles = new();
    private readonly List<(TextBlock Heading, List<Panel> Tiles)> _groups = new();
    private readonly List<LaunchCard> _hits = new();   // the tiles Alt+1 … Alt+9 open, in the order they lie on the page
    private List<string> _pins = new(), _recent = new();
    private bool _prefsRead, _quickDirty = true;
    private string[] _words = Array.Empty<string>();
    private Target _target = Target.None;              // what the box holds, when it is a thing to work on
    private KeyModifiers _clickMods;                   // what was held on the click a tile is about to answer
    private ToolInfo? _bestMatch;

    // The pinned and recently used lists, read once from the profile (tools that are gone are dropped).
    private void EnsurePrefs()
    {
        if (_prefsRead) return;
        _prefsRead = true;
        var profile = ProfileService.Instance;
        _pins = LauncherPrefs.Read(profile.GetSetting(LauncherPinsKey), LauncherPrefs.PinCap, Known);
        _recent = LauncherPrefs.Read(profile.GetSetting(LauncherRecentKey), LauncherPrefs.RecentCap, Known);

        static bool Known(string tag) => ToolCatalog.Find(tag) is not null;
    }

    // A heading and its cards per group, in catalog order, built the first time a new tab shows; LauncherPanel lays them
    // out. The chips over them (pinned, recent) are built with them and again whenever either list changes.
    private void BuildLauncher()
    {
        if (_tiles.Count == 0)
        {
            List<Panel>? tiles = null;
            string? group = null;
            foreach (var tool in ToolCatalog.All)
            {
                if (tiles is null || tool.Group != group)
                {
                    group = tool.Group;
                    var heading = new TextBlock { Text = group };
                    heading.Classes.Add("launchGroup");
                    LauncherStack.Children.Add(heading);
                    _groups.Add((heading, tiles = new List<Panel>()));
                }
                var card = MakeTile(tool);
                LauncherStack.Children.Add(card.Tile);
                tiles.Add(card.Tile);
                _tiles.Add(card);
            }
        }
        if (_quickDirty) BuildQuick();
        LayoutLauncher();
    }

    // The cards fill the height the launcher has below its search box and its chips, when they fit in it with room to
    // spare. While a search is typed they keep their own height: a page showing two cards would stretch them absurdly.
    private void LayoutLauncher()
    {
        double height = LauncherScroll.Bounds.Height;
        double quick = LauncherQuick.IsVisible ? Math.Max(LauncherQuick.Bounds.Height, LauncherQuick.DesiredSize.Height) : 0;
        LauncherStack.FitHeight = height > 0 && _words.Length == 0
            ? Math.Max(0, height - 10 - quick)
            : double.PositiveInfinity;
    }

    // ---- launcher: pinned and recent ----

    // The chips over the cards: the pinned tools, then the ones opened last (a pinned tool is left out of that row, it is
    // already a click away). Nothing is drawn when both lists are empty, so a first start looks as it always did.
    private void BuildQuick()
    {
        EnsurePrefs();
        _quickDirty = false;
        LauncherQuick.Children.Clear();
        var recent = _recent.Where(tag => !_pins.Contains(tag, StringComparer.Ordinal)).ToList();
        if (_pins.Count > 0) LauncherQuick.Children.Add(MakeChipRow("Pinned", _pins));
        if (recent.Count > 0) LauncherQuick.Children.Add(MakeChipRow("Recent", recent));
        LauncherQuick.IsVisible = LauncherQuick.Children.Count > 0 && _words.Length == 0;
        LayoutLauncher();
    }

    private Control MakeChipRow(string label, IReadOnlyList<string> tags)
    {
        var text = new TextBlock { Text = label };
        text.Classes.Add("launchRowLabel");
        var chips = new WrapPanel();
        foreach (string tag in tags)
            if (ToolCatalog.Find(tag) is { } tool) chips.Children.Add(MakeChip(tool));
        Grid.SetColumn(chips, 1);
        return new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("Auto,*"),
            Margin = new Thickness(0, 0, 0, 4),
            Children = { text, chips },
        };
    }

    private Button MakeChip(ToolInfo tool)
    {
        var name = new TextBlock { Text = tool.Title };
        Grid.SetColumn(name, 1);
        var chip = new Button
        {
            Content = new Grid
            {
                ColumnDefinitions = new ColumnDefinitions("Auto,*"),
                Children = { MakeBadge(tool, chip: true), name },
            },
        };
        chip.Classes.Add("launchChip");
        AutomationProperties.SetName(chip, tool.Title);
        ToolTip.SetTip(chip, tool.Summary);
        chip.AddHandler(PointerPressedEvent, OnPickPressed, RoutingStrategies.Tunnel);
        chip.AddHandler(KeyDownEvent, OnPickKey, RoutingStrategies.Tunnel);
        chip.Click += (_, _) => OpenPicked(tool);
        chip.ContextFlyout = PinMenu(tool, chip);
        return chip;
    }

    // The tool's glyph in its own color (ToolCatalog.Hue, as on its tab): the board's badge, the smaller chip one, or the
    // middle size the details popover shows.
    private Border MakeBadge(ToolInfo tool, bool chip = false, bool tile = false)
    {
        var glyph = new Avalonia.Controls.Shapes.Path { Data = Glyph(tool.IconKey) };
        glyph.Classes.Add("ico");
        var badge = new Border { Child = glyph, VerticalAlignment = VerticalAlignment.Center };
        badge.Classes.Add("launchBadge");
        if (chip) badge.Classes.Add("chip");
        if (tile) badge.Classes.Add("tile");
        badge.Classes.Add("hue" + ToolCatalog.Hue(tool.Tag));
        return badge;
    }

    // Right-click a tile or a chip: read what the tool does, pin it over the board, or unpin it; a tool that opens in many
    // tabs can be asked for a further one here too (the same as Ctrl+click on the tile).
    private MenuFlyout PinMenu(ToolInfo tool, Control? anchor = null)
    {
        var pin = new MenuItem();
        pin.Click += (_, _) => TogglePin(tool);
        var menu = new MenuFlyout();
        if (anchor is not null)
        {
            var about = new MenuItem { Header = "What " + tool.Title + " does" };
            about.Click += (_, _) => ShowDetails(tool, anchor);
            menu.Items.Add(about);
        }
        menu.Items.Add(pin);
        if (tool.AllowsMany)
        {
            var another = new MenuItem { Header = "Open in a new tab" };
            another.Click += (_, _) => OpenFromLauncher(tool, newTab: true);
            menu.Items.Add(another);
        }
        menu.Opening += (_, _) =>
        {
            EnsurePrefs();
            bool pinned = _pins.Contains(tool.Tag, StringComparer.Ordinal);
            bool full = _pins.Count >= LauncherPrefs.PinCap;
            pin.Header = pinned ? "Unpin" : full ? "Pin (the row is full)" : "Pin to the top";
            pin.IsEnabled = pinned || !full;
        };
        return menu;
    }

    private void TogglePin(ToolInfo tool)
    {
        EnsurePrefs();
        var next = LauncherPrefs.TogglePin(_pins, tool.Tag, out _);
        if (next.SequenceEqual(_pins, StringComparer.Ordinal)) return;
        _pins = next;
        ProfileService.Instance.SetSetting(LauncherPinsKey, LauncherPrefs.Write(_pins));
        QuickChanged();
    }

    // A tool that was opened goes to the front of the Recent row. Opening the same one again only moves it up, so the
    // setting is written only when the row really changed.
    private void RecordRecent(ToolInfo tool)
    {
        EnsurePrefs();
        var next = LauncherPrefs.Touch(_recent, tool.Tag);
        if (next.SequenceEqual(_recent, StringComparer.Ordinal)) return;
        _recent = next;
        ProfileService.Instance.SetSetting(LauncherRecentKey, LauncherPrefs.Write(_recent));
        QuickChanged();
    }

    // The chips are built again, posted: a chip or a card is usually in the middle of answering the click that changed
    // the rows, and clearing them under it would take the clicked control out of the tree. A launcher that isn't showing
    // waits for the next one to open (BuildLauncher).
    private void QuickChanged()
    {
        _quickDirty = true;
        Dispatcher.UIThread.Post(() =>
        {
            if (_quickDirty && IsLauncherOpen) BuildQuick();
        }, DispatcherPriority.Background);
    }

    // ---- launcher: the cards ----

    // One tool on the board: its glyph in its own color, its name under it, and the line that says what it would do with
    // what is in the box. What the tool is for is its tooltip now that the whole catalog is on one page; the (!) popover
    // it used to have a button for is in the tile's own menu (PinMenu).
    private LaunchCard MakeTile(ToolInfo tool)
    {
        var name = new TextBlock();
        name.Classes.Add("launchTitle");
        var verb = new TextBlock();
        verb.Classes.Add("launchVerb");
        var stack = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Children = { MakeBadge(tool, tile: true), name, verb } };

        var card = new Button { Content = stack };
        card.Classes.Add("launchCard");
        AutomationProperties.SetName(card, tool.Title);
        AutomationProperties.SetHelpText(card, tool.Summary);
        ToolTip.SetTip(card, tool.Summary);
        card.AddHandler(PointerPressedEvent, OnPickPressed, RoutingStrategies.Tunnel);
        card.AddHandler(KeyDownEvent, OnPickKey, RoutingStrategies.Tunnel);
        card.Click += (_, _) => OpenPicked(tool);
        card.ContextFlyout = PinMenu(tool, card);

        var keyText = new TextBlock();
        var keyCap = new Border { Child = keyText };
        keyCap.Classes.Add("launchKey");

        var openText = new TextBlock { Text = "Open" };
        var openPill = new Border { Child = openText };
        openPill.Classes.Add("launchOpen");

        var tile = new Panel { Children = { card, keyCap, openPill } };
        tile.Classes.Add("launchTile");
        var made = new LaunchCard(tool, tile, card, name, verb, keyCap, keyText, openText);
        WriteCard(made, Array.Empty<string>());
        return made;
    }

    // What was held when a card or chip was clicked, or when Enter or Space picked it: Ctrl (Cmd) asks for a tab of its
    // own. Button.Click says nothing about the keyboard, so it is taken on the way in and used by the click that follows.
    private void OnPickPressed(object? sender, PointerPressedEventArgs e) => _clickMods = e.KeyModifiers;

    private void OnPickKey(object? sender, KeyEventArgs e)
    {
        if (e.Key is Key.Enter or Key.Space) _clickMods = e.KeyModifiers;
    }

    private void OpenPicked(ToolInfo tool)
    {
        var held = _clickMods;
        _clickMods = KeyModifiers.None;
        OpenFromLauncher(tool, held.HasFlag(Command));
    }

    /// <summary>A tile's name, with the words a search found marked. Written again on every change to the box; with
    /// nothing typed, or with a target in it, it is plain text.</summary>
    private static void WriteCard(LaunchCard card, IReadOnlyList<string> words)
    {
        Mark(card.Name, card.Tool.Title, words);

        static void Mark(TextBlock block, string text, IReadOnlyList<string> words)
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
    }

    // The (!) popover: what the tool does, its main features, what it is like, how its tabs work, and Open.
    private void ShowDetails(ToolInfo tool, Control anchor)
    {
        var badge = MakeBadge(tool);
        var title = new TextBlock { Text = tool.Title };
        title.Classes.Add("infoTitle");
        var summary = new TextBlock { Text = tool.Summary };
        summary.Classes.Add("infoMuted");
        var names = new StackPanel { Margin = new Thickness(10, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center, Children = { title, summary } };
        Grid.SetColumn(names, 1);
        var head = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*"), Children = { badge, names } };

        var points = new StackPanel { Spacing = 5 };
        foreach (var detail in tool.Details)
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

        var flyout = new Flyout { Content = panel, Placement = PlacementMode.BottomEdgeAlignedRight };
        open.Click += (_, _) =>
        {
            flyout.Hide();
            OpenFromLauncher(tool);
        };
        flyout.ShowAt(anchor);

        static TextBlock Muted(string text)
        {
            var block = new TextBlock { Text = text };
            block.Classes.Add("infoMuted");
            return block;
        }
    }

    // A tool with a tab says so on its card: "Open", or how many tabs it has, in the color of what runs in them (the most
    // pressing one: down, then waiting, then running) as the tabs show it. Clicking such a card goes to that tab.
    private void MarkLauncher()
    {
        if (_tiles.Count == 0) return;
        var open = new Dictionary<string, (ToolState State, int Tabs)>(StringComparer.Ordinal);
        foreach (var tab in Tabs)
        {
            if (tab.Tool is not { } tool) continue;
            open.TryGetValue(tool.Tag, out var seen);
            open[tool.Tag] = (seen.Tabs > 0 && seen.State > tab.State ? seen.State : tab.State, seen.Tabs + 1);
        }
        foreach (var card in _tiles)
        {
            bool has = open.TryGetValue(card.Tool.Tag, out var seen);
            card.Tile.Classes.Set("open", has);
            card.Tile.Classes.Set("running", has && seen.State == ToolState.Running);
            card.Tile.Classes.Set("waiting", has && seen.State == ToolState.Waiting);
            card.Tile.Classes.Set("down", has && seen.State == ToolState.Down);
            if (has) card.OpenText.Text = seen.Tabs > 1 ? seen.Tabs + " tabs" : "Open";
        }
    }

    // ---- launcher: search and keys ----

    // A new tab is for picking a tool: the search box takes the keys, so typing finds one at once. Posted, like the About
    // box's focus: after the launcher is laid out, and after a click on + has put the focus on that button.
    private void FocusSearch()
    {
        if (!IsLauncherOpen) return;
        Dispatcher.UIThread.Post(() =>
        {
            if (IsLauncherOpen && !IsAboutOpen()) LauncherSearch.Focus();
        }, DispatcherPriority.Background);
    }

    // What the box holds, read on every keystroke (ToolTarget), and what the board makes of it. Nothing is ever hidden or
    // moved: a tool that can use it says what it would do ("ping it"), or stays lit because the words found it; the rest
    // fade where they stand. The first nine that answer take a key cap (Alt and that number opens one), and the first of
    // them is the one Enter opens. With the box empty every tile is itself again and the chips are back.
    private void FilterLauncher()
    {
        if (_tiles.Count == 0) return;
        string typed = (LauncherSearch.Text ?? string.Empty).Trim();
        _target = Target.Read(typed);
        _words = _target.Kind == TargetKind.Words ? typed.Split(' ', StringSplitOptions.RemoveEmptyEntries) : Array.Empty<string>();

        // what each tile would do with a target, or how well the words fit it
        var verbs = new string?[_tiles.Count];
        var scores = new int[_tiles.Count];
        int answering = 0;
        for (int i = 0; i < _tiles.Count; i++)
        {
            verbs[i] = _target.IsAddress ? _target.Verb(_tiles[i].Tool.Tag) : null;
            scores[i] = _words.Length > 0 ? ToolCatalog.Match(_tiles[i].Tool, _words) : 0;
            if (Answers(i)) answering++;
        }

        // What Enter opens: with a target, the tool its kind calls for (Target.Suggests), else the first that can use it;
        // with words, the best match, a tie going to the first in board order.
        int pick = -1;
        for (int i = 0; i < _tiles.Count; i++)
        {
            if (!Answers(i)) continue;
            if (_target.IsAddress)
            {
                if (pick < 0 || string.Equals(_tiles[i].Tool.Tag, _target.Suggests, StringComparison.Ordinal)) pick = i;
            }
            else if (pick < 0 || scores[i] > scores[pick]) pick = i;
        }
        _bestMatch = pick < 0 ? null : _tiles[pick].Tool;

        // Nothing answers a search: the board stays as it is rather than fading whole, and the line under the box says so.
        bool fade = answering > 0;
        _hits.Clear();
        for (int i = 0; i < _tiles.Count; i++)
        {
            var card = _tiles[i];
            card.Tile.Classes.Set("dim", fade && !Answers(i));
            card.Tile.Classes.Set("best", i == pick);
            card.Verb.Text = verbs[i] ?? string.Empty;
            WriteCard(card, _words);
            bool numbered = fade && Answers(i) && _hits.Count < 9;
            if (numbered) _hits.Add(card);
            card.KeyCap.IsVisible = numbered;
            if (numbered) card.KeyText.Text = _hits.Count.ToString(CultureInfo.InvariantCulture);
        }

        LauncherQuick.IsVisible = _target.Kind == TargetKind.None && LauncherQuick.Children.Count > 0;
        LauncherHint.IsVisible = _bestMatch is not null;
        LauncherHint.Text = _bestMatch is null ? null
            : _target.IsAddress ? "Enter opens " + _bestMatch.Title + " with it"
            : _hits.Count > 1 ? "Enter opens " + _bestMatch.Title + "  ·  Alt+1…9"   // the key caps on the tiles
            : "Enter opens " + _bestMatch.Title;
        SayTarget(typed, answering);
        LayoutLauncher();

        bool Answers(int i) => _target.IsAddress ? verbs[i] is not null : scores[i] > 0;
    }

    // The line under the box: what the box's text was taken for and how many tools can use it (with, where the history
    // knows it, the last tool it was typed into), or why a search finds nothing. Nothing is looked up or resolved here:
    // it says only what the app already knows.
    private void SayTarget(string typed, int answering)
    {
        string? said = null, kind = null;
        if (_target.IsAddress)
        {
            kind = _target.Named;
            said = answering == 1 ? "1 tool can use it" : answering + " tools can use it";
            if (LastUsedIn(_target.Text) is { } before) said += "  ·  you had it in " + before;
        }
        else if (_words.Length > 0 && answering == 0)
        {
            said = "No tool answers “" + typed + "”. Try what you want to do: ports, certificate, speed.";
        }
        LauncherKind.IsVisible = kind is not null;
        LauncherKindText.Text = kind;
        LauncherSaid.Text = said;
        LauncherNote.IsVisible = said is not null;
    }

    // The tool this target was last typed into, where one of them has it in its history (ToolInfo.SubjectKey).
    private static string? LastUsedIn(string target)
    {
        foreach (var tool in ToolCatalog.All)
        {
            if (tool.SubjectKey is not { } key) continue;
            foreach (string was in HistoryService.Instance.Get(key))
                if (string.Equals(was, target, StringComparison.OrdinalIgnoreCase)) return tool.Title;
        }
        return null;
    }

    private IEnumerable<Button> ShownCards() => _tiles.Where(card => card.Tile.IsVisible).Select(card => card.Card);

    // In the search box: Enter opens the best match (with Ctrl, or Cmd, in a tab of its own), Alt and a number the card
    // carrying it, Escape empties the box (with it empty the shell's Escape applies: back to the tab before), Down goes
    // to the first card.
    private void OnSearchKeyDown(object? sender, KeyEventArgs e)
    {
        if (TryNumberKey(e))
        {
            e.Handled = true;
            return;
        }
        if (e.Key == Key.Enter && _bestMatch is { } tool && (e.KeyModifiers == KeyModifiers.None || e.KeyModifiers == Command))
        {
            e.Handled = true;
            OpenFromLauncher(tool, e.KeyModifiers == Command);
            return;
        }
        if (e.KeyModifiers != KeyModifiers.None) return;
        if (e.Key == Key.Escape && !string.IsNullOrEmpty(LauncherSearch.Text))
        {
            e.Handled = true;
            LauncherSearch.Text = string.Empty;
        }
        else if (e.Key == Key.Down && ShownCards().FirstOrDefault() is { } first)
        {
            e.Handled = true;
            first.Focus(NavigationMethod.Directional);
        }
    }

    // Alt and a number opens the card carrying that key cap (they show while a search is typed); with Ctrl (Cmd) held
    // too, in a tab of its own.
    private bool TryNumberKey(KeyEventArgs e)
    {
        if (!e.KeyModifiers.HasFlag(KeyModifiers.Alt) || e.Key is < Key.D1 or > Key.D9) return false;
        int at = e.Key - Key.D1;
        if (at >= _hits.Count) return false;
        OpenFromLauncher(_hits[at].Tool, e.KeyModifiers.HasFlag(Command));
        return true;
    }

    // On a card: the arrows walk the cards as they lie on the page (groups sit side by side, so the next card in the
    // catalog isn't always the one to the right); up from the top row is the search box.
    private void OnCardKeyDown(object? sender, KeyEventArgs e)
    {
        if (TryNumberKey(e))
        {
            e.Handled = true;
            return;
        }
        if (e.KeyModifiers != KeyModifiers.None || e.Key is not (Key.Left or Key.Right or Key.Up or Key.Down)) return;
        if (e.Source is not Button from || !from.Classes.Contains("launchCard")) return;
        var cards = ShownCards().ToList();
        if (!cards.Contains(from)) return;
        e.Handled = true;
        InputElement? to = CardToward(cards, from, e.Key);
        if (to is null && e.Key == Key.Up) to = LauncherSearch;
        to?.Focus(NavigationMethod.Directional);
    }

    // The card next to this one that way: in the nearest row (column) that way, the one most in line with it.
    private Button? CardToward(IReadOnlyList<Button> cards, Button from, Key way)
    {
        Point origin = Middle(from);
        Button? best = null;
        double bestAhead = double.MaxValue, bestAcross = double.MaxValue;
        foreach (var card in cards)
        {
            if (ReferenceEquals(card, from)) continue;
            Point at = Middle(card);
            double ahead = way switch
            {
                Key.Left => origin.X - at.X,
                Key.Right => at.X - origin.X,
                Key.Up => origin.Y - at.Y,
                _ => at.Y - origin.Y,
            };
            if (ahead < 1) continue;   // the same column (row), or the other way
            double across = way is Key.Left or Key.Right ? Math.Abs(at.Y - origin.Y) : Math.Abs(at.X - origin.X);
            if (ahead < bestAhead - 1 || (ahead <= bestAhead + 1 && across < bestAcross))
            {
                best = card;
                bestAhead = Math.Min(bestAhead, ahead);
                bestAcross = across;
            }
        }
        return best;

        Point Middle(Control c)
            => c.TranslatePoint(new Point(c.Bounds.Width / 2, c.Bounds.Height / 2), LauncherStack) ?? default;
    }

    // Typing with a card focused (after walking them with the arrows) goes on in the search box.
    private void OnCardTextInput(object? sender, TextInputEventArgs e)
    {
        if (e.Source is TextBox || string.IsNullOrWhiteSpace(e.Text) || e.Text.Any(char.IsControl)) return;
        e.Handled = true;
        LauncherSearch.Text = (LauncherSearch.Text ?? string.Empty) + e.Text;
        LauncherSearch.Focus();
        LauncherSearch.CaretIndex = LauncherSearch.Text.Length;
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
        if (tab is not null) tab.LastUsed = ++_useCounter;
        IsLauncherOpen = tab is null || tab.IsNewTab;
        FocusSearch();   // also from one new tab to the next (+ pressed on a new tab), where IsLauncherOpen stays as it is
        SaveTabs();
        if (tab?.Tool is not { } tool || _vm is null) return;
        BuildPage(tab, _vm);
        ToolViews.RefreshAfterRender(_vm, tool.Tag, "MainView.TabRefresh", tab.ViewModel, tab.SaveKey);
        (tab.ViewModel as CurlViewModel)?.MarkCurrentSaved();
    }

    private void BuildPage(NavTabItem tab, MainViewModel vm)
    {
        if (tab.Tool is not { } tool || tab.Content is not Decorator host) return;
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
