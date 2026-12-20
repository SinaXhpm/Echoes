using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Threading;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Presenters;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Echoes.Helpers;
using Echoes.ViewModels;

namespace Echoes.Views.Controls;

/// <summary>
/// The metadata the phone drawer shows for a tool: the section it starts (<see cref="Group"/>, e.g. "Diagnose"), its
/// name (<see cref="Title"/>) and one line on what it does (<see cref="Subtitle"/>), the last two as the page header.
/// </summary>
public interface INavInfo
{
    string? Group { get; }
    string? Title { get; }
    string? Subtitle { get; }
}

/// <summary>
/// A desktop tab: one tool instance (<see cref="Tool"/>; which of the tool's tabs it is, <see cref="InstanceId"/>; the
/// settings it keeps, <see cref="Store"/>; its view-model once its page is built), or a new tab (no tool: the launcher).
/// A tool's content is an empty host its page is built in the first time the tab is shown (ToolViews). Closing a tab
/// ends what runs in it (MainView).
/// </summary>
public class NavTabItem : TabItem
{
    public static readonly StyledProperty<Geometry?> GlyphProperty =
        AvaloniaProperty.Register<NavTabItem, Geometry?>(nameof(Glyph));
    public static readonly StyledProperty<string?> TipProperty =
        AvaloniaProperty.Register<NavTabItem, string?>(nameof(Tip));

    /// <summary>Raised (bubbling) by the tab's close button or a middle click; the shell decides what follows.</summary>
    public static readonly RoutedEvent<RoutedEventArgs> CloseRequestedEvent =
        RoutedEvent.Register<NavTabItem, RoutedEventArgs>(nameof(CloseRequested), RoutingStrategies.Bubble);

    public NavTabItem(ToolInfo? tool, int instanceId, ToolStore? store)
    {
        Tool = tool;
        InstanceId = tool is null ? 0 : instanceId;
        Store = tool is null ? null : store ?? ToolStore.Main;
        Tag = tool?.Tag;
        Classes.Add("navtab");
        // the tool's own colour, kept for ever (ToolCatalog.Hue): "hueTeal" picks the styles in MainView.axaml. A new
        // tab has no tool and stays grey.
        if (tool is not null) Classes.Add("hue" + ToolCatalog.Hue(tool.Tag));
        if (tool is not null) Content = new Decorator();
    }

    /// <summary>The tool; null for a new tab.</summary>
    public ToolInfo? Tool { get; }

    /// <summary>0: the tool's first tab (its settings are the tool's own, as on the phone); else a further tab's id.</summary>
    public int InstanceId { get; }

    public ToolStore? Store { get; }

    /// <summary>The view-model of the tool's page, once built. The tab watches it for <see cref="State"/>.</summary>
    public object? ViewModel
    {
        get => _viewModel;
        set
        {
            if (ReferenceEquals(_viewModel, value)) return;
            if (_viewModel is INotifyPropertyChanged old) old.PropertyChanged -= OnModelChanged;
            _viewModel = value;
            if (value is INotifyPropertyChanged now) now.PropertyChanged += OnModelChanged;
            bool wasUnseen = _unseen;
            _unseen = false;
            if (!UpdateState() && wasUnseen) ShowState();
        }
    }

    private object? _viewModel;

    // ---- what runs in the tab: a dot in place of its glyph ----

    /// <summary>What the tool in this tab is doing (<see cref="IToolSession.State"/>), shown as a dot in place of the tab's
    /// glyph (green running, amber waiting, red down) by the pseudo-classes :running, :waiting, :down.</summary>
    public ToolState State => _state;

    /// <summary>Its run ended while another tab was chosen: a blue dot (:unseen) until this tab is chosen again, so a scan
    /// or a speed test finished in the background is noticed.</summary>
    public bool IsUnseen => _unseen;

    /// <summary>Raised when <see cref="State"/> or <see cref="IsUnseen"/> changes (UI thread).</summary>
    public event EventHandler? StateChanged;

    private ToolState _state;
    private bool _unseen;

    // A view-model may raise its changes from a worker thread; the state is read and shown on the UI thread, by one queued
    // check however many changes come in meanwhile (a capture raises several every 150 ms).
    private void OnModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (Dispatcher.UIThread.CheckAccess())
        {
            UpdateState();
            return;
        }
        if (Interlocked.Exchange(ref _checkQueued, 1) == 1) return;
        Dispatcher.UIThread.Post(() =>
        {
            Volatile.Write(ref _checkQueued, 0);
            UpdateState();
        });
    }

    private int _checkQueued;

    // Reads the state again; true when it changed (and is shown).
    private bool UpdateState()
    {
        var state = (_viewModel as IToolSession)?.State ?? ToolState.Idle;
        if (state == _state) return false;
        bool ended = state == ToolState.Idle && _state != ToolState.Idle;
        _state = state;
        // a run that ends while the tab is out of sight leaves the blue dot; a new one takes its place
        _unseen = ended ? !IsSelected : _unseen && state == ToolState.Idle;
        ShowState();
        return true;
    }

    private void ShowState()
    {
        PseudoClasses.Set(":running", _state == ToolState.Running);
        PseudoClasses.Set(":waiting", _state == ToolState.Waiting);
        PseudoClasses.Set(":down", _state == ToolState.Down);
        PseudoClasses.Set(":unseen", _state == ToolState.Idle && _unseen);
        UpdateTip();
        StateChanged?.Invoke(this, EventArgs.Empty);
    }

    // The tooltip says what the dot means: "Ping: 1.1.1.1 · running".
    private void UpdateTip()
    {
        string? note = _state switch
        {
            ToolState.Running => "running",
            ToolState.Waiting => "waiting",
            ToolState.Down => "something is down",
            _ => _unseen ? "finished while you were away" : null,
        };
        TipShown = note is null ? Tip : string.IsNullOrEmpty(Tip) ? note : Tip + " · " + note;
        AutomationProperties.SetHelpText(this, note);
    }

    public static readonly DirectProperty<NavTabItem, string?> TipShownProperty =
        AvaloniaProperty.RegisterDirect<NavTabItem, string?>(nameof(TipShown), o => o.TipShown);

    /// <summary>The tab's tooltip: <see cref="Tip"/>, and what runs in it.</summary>
    public string? TipShown
    {
        get => _tipShown;
        private set => SetAndRaise(TipShownProperty, ref _tipShown, value);
    }

    private string? _tipShown;

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == TipProperty) UpdateTip();
        // chosen again: whatever finished here has been seen
        else if (change.Property == IsSelectedProperty && IsSelected && _unseen)
        {
            _unseen = false;
            ShowState();
        }
    }

    /// <summary>When the tab was last the chosen one (relative to the others).</summary>
    public long LastUsed { get; set; }

    /// <summary>Pinned: first in the bar, its glyph only, no close button (:pinned); a middle click and "Close other
    /// tabs" leave it. The shell keeps the pinned tabs together at the start.</summary>
    public bool IsPinned
    {
        get => _pinned;
        set
        {
            if (_pinned == value) return;
            _pinned = value;
            PseudoClasses.Set(":pinned", value);
            InvalidateMeasure();
        }
    }

    private bool _pinned;

    /// <summary>The name the user gave the tab (Rename); null: the tool's own label.</summary>
    public string? CustomName { get; set; }

    // Set by the row: a tab on a row above the last one (:upper). Chosen, it is framed all round instead of opening into
    // the page, which is below the last row.
    internal void SetUpperRow(bool upper) => PseudoClasses.Set(":upper", upper);

    /// <summary>The shell's watch on <see cref="Store"/> for the tab's label, removed when the tab closes.</summary>
    public Action<string>? SubjectWatch { get; set; }

    public bool IsNewTab => Tool is null;

    /// <summary>The tab in the saved list: "PING" (the tool's first tab), "PING#7" (a further one) or "NEW".</summary>
    public string SaveKey => Tool is null ? NewTabKey
        : InstanceId == 0 ? Tool.Tag : Tool.Tag + "#" + InstanceId.ToString(CultureInfo.InvariantCulture);

    public const string NewTabKey = "NEW";

    /// <summary>The tool's 24-unit glyph (Assets/ToolIcons.axaml), drawn at the start of the tab.</summary>
    public Geometry? Glyph { get => GetValue(GlyphProperty); set => SetValue(GlyphProperty, value); }

    public string? Tip { get => GetValue(TipProperty); set => SetValue(TipProperty, value); }

    public event EventHandler<RoutedEventArgs>? CloseRequested
    {
        add => AddHandler(CloseRequestedEvent, value);
        remove => RemoveHandler(CloseRequestedEvent, value);
    }

    private Button? _close;

    protected override void OnApplyTemplate(TemplateAppliedEventArgs e)
    {
        base.OnApplyTemplate(e);
        if (_close is not null) _close.Click -= OnCloseClick;
        _close = e.NameScope.Find<Button>("PART_Close");
        if (_close is not null) _close.Click += OnCloseClick;
    }

    private void OnCloseClick(object? sender, RoutedEventArgs e)
    {
        e.Handled = true;
        RaiseEvent(new RoutedEventArgs(CloseRequestedEvent, this));
    }

    // A middle click closes a tab, as in a browser; not a pinned one (the menu's Close does).
    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        if (e.InitialPressMouseButton == MouseButton.Middle && !IsPinned)
        {
            e.Handled = true;
            RaiseEvent(new RoutedEventArgs(CloseRequestedEvent, this));
        }
    }

    // Styled (and themed) as a plain TabItem: selectors like "TabItem.navtab" match it.
    protected override Type StyleKeyOverride => typeof(TabItem);
}

/// <summary>
/// The desktop shell's TabControl. Unlike a plain one it may have nothing selected for a moment (the shell always keeps
/// one tab: a new tab when the last one closes).
/// </summary>
public class ShellTabControl : TabControl
{
    public ShellTabControl() => SelectionMode = SelectionMode.Single;

    protected override Type StyleKeyOverride => typeof(TabControl);
}

/// <summary>
/// Where each tab of the bar goes: in order, left to right, on a new row when the next one doesn't fit, each at its
/// natural width (its label in full, up to its MaxWidth). Up to <see cref="MaxRows"/> rows; past that the tabs narrow,
/// the widest first (the largest common width cap at which they fit), down to each one's MinWidth and then down to
/// <see cref="Floor"/>; only then does a further row come. A pinned tab keeps its width (its glyph only). No tab is ever
/// hidden or scrolled out of view.
/// </summary>
internal static class TabWrap
{
    public const int MaxRows = 3;

    /// <summary>The narrowest a tab gets when even its MinWidth leaves too many rows: its glyph and a few letters.</summary>
    public const double Floor = 56;

    /// <summary>The narrowest on a single row (the "One row" setting): its glyph only.</summary>
    public const double IconFloor = 40;

    public readonly record struct Slot(int Row, double X, double Width);

    /// <param name="natural">Each tab's width with its label in full.</param>
    /// <param name="min">Each tab's MinWidth.</param>
    /// <param name="fixedWidth">A tab that keeps its natural width (a pinned one).</param>
    /// <param name="room">The width of a row (not a positive number: no limit, one row).</param>
    /// <param name="spacing">Between two tabs on a row.</param>
    /// <param name="maxRows">How many rows before the tabs narrow.</param>
    /// <param name="floor">The narrowest a tab gets before a further row comes.</param>
    public static Slot[] Layout(IReadOnlyList<double> natural, IReadOnlyList<double> min, IReadOnlyList<bool> fixedWidth,
                                double room, double spacing, int maxRows = MaxRows, double floor = Floor)
    {
        maxRows = Math.Max(1, maxRows);
        int n = natural.Count;
        var slots = new Slot[n];
        if (n == 0) return slots;
        if (!(room > 0)) room = double.PositiveInfinity;
        var widths = new double[n];
        Widths(natural, min, fixedWidth, double.PositiveInfinity, keepMin: true, room, floor, widths);
        if (Wrap(widths, room, spacing, null) <= maxRows)
        {
            Wrap(widths, room, spacing, slots);
            return slots;
        }
        double widest = 0;
        for (int i = 0; i < n; i++)
            if (!fixedWidth[i]) widest = Math.Max(widest, Math.Min(natural[i], room));
        foreach (bool keepMin in new[] { true, false })
        {
            double low = keepMin ? Narrowest(min, fixedWidth, floor) : floor;
            Widths(natural, min, fixedWidth, low, keepMin, room, floor, widths);
            if (Wrap(widths, room, spacing, null) > maxRows) continue;   // not even this narrow: the next stage
            // fewer rows as the cap goes down: the largest cap that fits, to half a pixel
            double fits = low, fails = Math.Max(low, widest);
            while (fails - fits > 0.5)
            {
                double cap = (fits + fails) / 2;
                Widths(natural, min, fixedWidth, cap, keepMin, room, floor, widths);
                if (Wrap(widths, room, spacing, null) <= maxRows) fits = cap;
                else fails = cap;
            }
            Widths(natural, min, fixedWidth, fits, keepMin, room, floor, widths);
            Wrap(widths, room, spacing, slots);
            return slots;
        }
        // too many tabs for maxRows rows even at the floor: that narrow, on as many rows as they take (none is hidden)
        Widths(natural, min, fixedWidth, floor, keepMin: false, room, floor, widths);
        Wrap(widths, room, spacing, slots);
        return slots;
    }

    /// <summary>Left to right, a new row when the next tab doesn't fit (alone on its row a tab always goes). Fills
    /// <paramref name="into"/> when given; the number of rows.</summary>
    public static int Wrap(double[] widths, double room, double spacing, Slot[]? into)
    {
        int row = 0;
        double end = 0;
        for (int i = 0; i < widths.Length; i++)
        {
            double x = i == 0 ? 0 : end + spacing;
            // half a pixel of slack: a row that fits exactly still fits after layout rounding
            if (i > 0 && x + widths[i] > room + 0.5)
            {
                row++;
                x = 0;
            }
            if (into is not null) into[i] = new Slot(row, x, widths[i]);
            end = x + widths[i];
        }
        return row + 1;
    }

    private static double Narrowest(IReadOnlyList<double> min, IReadOnlyList<bool> fixedWidth, double floor)
    {
        double low = double.PositiveInfinity;
        for (int i = 0; i < min.Count; i++)
            if (!fixedWidth[i]) low = Math.Min(low, min[i]);
        return double.IsInfinity(low) ? floor : low;
    }

    // Each tab's width under a cap: a narrower tab keeps its own; none below its MinWidth (keepMin) or else the floor,
    // and none wider than a row.
    private static void Widths(IReadOnlyList<double> natural, IReadOnlyList<double> min, IReadOnlyList<bool> fixedWidth,
                               double cap, bool keepMin, double room, double floor, double[] into)
    {
        for (int i = 0; i < natural.Count; i++)
        {
            double lowest = keepMin ? min[i] : Math.Min(min[i], floor);
            double w = fixedWidth[i] ? natural[i] : Math.Max(lowest, Math.Min(natural[i], cap));
            into[i] = Math.Min(w, room);
        }
    }
}

/// <summary>
/// The top bar's tabs, in their order, on as many rows as they need (<see cref="TabWrap"/>): every tab shows and nothing
/// scrolls. A tab can be dragged to another place, onto another row too (<see cref="Reordered"/>).
/// </summary>
public sealed class TabStripPanel : Panel
{
    public static readonly StyledProperty<double> SpacingProperty =
        AvaloniaProperty.Register<TabStripPanel, double>(nameof(Spacing));

    public static readonly StyledProperty<double> RowSpacingProperty =
        AvaloniaProperty.Register<TabStripPanel, double>(nameof(RowSpacing), 4);

    public static readonly StyledProperty<int> MaxRowsProperty =
        AvaloniaProperty.Register<TabStripPanel, int>(nameof(MaxRows), TabWrap.MaxRows);

    public static readonly StyledProperty<double> TabMinWidthProperty =
        AvaloniaProperty.Register<TabStripPanel, double>(nameof(TabMinWidth), 104);

    static TabStripPanel() => AffectsMeasure<TabStripPanel>(SpacingProperty, RowSpacingProperty, MaxRowsProperty, TabMinWidthProperty);

    /// <summary>How narrow a tab gets before a new row comes (by the tab size). It is the row's, not the tab's own
    /// MinWidth: a tab narrowed past it (one row, or very many tabs) is laid out at the width it got, its label trimmed,
    /// where a MinWidth of its own made it spill over its neighbours.</summary>
    public double TabMinWidth { get => GetValue(TabMinWidthProperty); set => SetValue(TabMinWidthProperty, value); }

    /// <summary>Rows before the tabs narrow: 3, or 1 for the "One row" setting (the tabs narrow down to their glyph).</summary>
    public int MaxRows { get => GetValue(MaxRowsProperty); set => SetValue(MaxRowsProperty, value); }

    public TabStripPanel()
    {
        // on the row, not on each tab: a pressed tab keeps the pointer, and its moves come up through here (also the ones
        // a tab has marked handled)
        AddHandler(PointerPressedEvent, OnTabPressed, RoutingStrategies.Bubble, handledEventsToo: true);
        AddHandler(PointerMovedEvent, OnTabMoved, RoutingStrategies.Bubble, handledEventsToo: true);
        AddHandler(PointerReleasedEvent, OnTabReleased, RoutingStrategies.Bubble, handledEventsToo: true);
    }

    /// <summary>Between two tabs on a row.</summary>
    public double Spacing { get => GetValue(SpacingProperty); set => SetValue(SpacingProperty, value); }

    /// <summary>Between two rows.</summary>
    public double RowSpacing { get => GetValue(RowSpacingProperty); set => SetValue(RowSpacingProperty, value); }

    private readonly List<Control> _tabs = new();   // the tabs showing, in order, parallel to _slots
    private TabWrap.Slot[] _slots = Array.Empty<TabWrap.Slot>();
    private double _rowHeight, _room = double.PositiveInfinity;
    private int _rows;

    /// <summary>How many rows the tabs take.</summary>
    public int RowCount => _rows;

    /// <summary>One row's height (a tab's).</summary>
    public double RowHeight => _rowHeight;

    /// <summary>Where the last tab ends, on the last row: the + goes right after it (<see cref="TabBarPanel"/>).</summary>
    public double LastRowEnd => _slots.Length == 0 ? 0 : _slots[^1].X + _slots[^1].Width;

    /// <summary>The last row's top.</summary>
    public double LastRowTop => RowTop(_rows - 1);

    private double RowTop(int row) => Math.Max(0, row) * (_rowHeight + RowSpacing);

    protected override Size MeasureOverride(Size availableSize)
    {
        _tabs.Clear();
        double height = 0;
        foreach (var child in Children)
        {
            if (!child.IsVisible) continue;
            child.Measure(new Size(double.PositiveInfinity, availableSize.Height));
            _tabs.Add(child);
            height = Math.Max(height, child.DesiredSize.Height);
        }
        _rowHeight = height;
        _room = availableSize.Width;
        int n = _tabs.Count;
        if (n == 0)
        {
            _slots = Array.Empty<TabWrap.Slot>();
            _rows = 0;
            return default;
        }
        var natural = new double[n];
        var min = new double[n];
        var fixedWidth = new bool[n];
        for (int i = 0; i < n; i++)
        {
            natural[i] = _tabs[i].DesiredSize.Width;
            min[i] = Math.Max(_tabs[i].MinWidth, TabMinWidth);
            fixedWidth[i] = _tabs[i] is NavTabItem { IsPinned: true };
        }
        int maxRows = Math.Max(1, MaxRows);
        _slots = TabWrap.Layout(natural, min, fixedWidth, availableSize.Width, Spacing, maxRows,
                                maxRows == 1 ? TabWrap.IconFloor : TabWrap.Floor);
        double width = 0;
        for (int i = 0; i < n; i++)
        {
            // a narrowed tab trims its label to the width it got
            if (_slots[i].Width < natural[i] - 0.5) _tabs[i].Measure(new Size(_slots[i].Width, availableSize.Height));
            width = Math.Max(width, _slots[i].X + _slots[i].Width);
        }
        _rows = _slots[^1].Row + 1;
        // The + after the last tab (TabBarPanel) moves with it. A change inside a row that leaves this row's size as it
        // was (a tab added to the last row, the chosen one showing its close button) doesn't lay the bar out again by
        // itself, and the + stayed behind, under a tab.
        if (LastRowEnd != _lastEnd || LastRowTop != _lastTop)
        {
            _lastEnd = LastRowEnd;
            _lastTop = LastRowTop;
            this.FindAncestorOfType<TabBarPanel>()?.InvalidateMeasure();
        }
        return new Size(width, _rows * _rowHeight + (_rows - 1) * RowSpacing);
    }

    private double _lastEnd = double.NaN, _lastTop = double.NaN;

    protected override Size ArrangeOverride(Size finalSize)
    {
        for (int i = 0; i < _tabs.Count && i < _slots.Length; i++)
        {
            var slot = _slots[i];
            _tabs[i].Arrange(new Rect(slot.X, RowTop(slot.Row), slot.Width, _rowHeight));
            if (_tabs[i] is NavTabItem tab) tab.SetUpperRow(slot.Row < _rows - 1);
        }
        foreach (var child in Children)
            if (!child.IsVisible) child.Arrange(default);
        if (_dragging) ShowDrag();   // laid out again under a drag (the window resized): the same drag on the new places
        return finalSize;
    }

    // ---- dragging a tab to another place ----

    /// <summary>A tab was dragged to another place: the tab, and the index among the row's children it goes to. The row
    /// only shows the drag; the shell moves the tab (keeping the pinned ones first).</summary>
    public event Action<Control, int>? Reordered;

    private const double DragStart = 6;   // how far the pointer goes on a pressed tab before it is a drag and not a click
    private Control? _pressed;            // the tab the pointer went down on
    private bool _dragging;
    private Point _pressAt;
    private Vector _dragBy;
    private int _dropAt = -1;             // the place in the order the dragged tab would take

    private void OnTabPressed(object? sender, PointerPressedEventArgs e)
    {
        if (_dragging) return;
        _pressed = null;
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) return;
        Control? tab = null;
        for (var v = e.Source as Visual; v is not null && !ReferenceEquals(v, this); v = v.GetVisualParent())
        {
            if (v is Button) return;   // a tab's close button is its own click
            if (v is Control c && ReferenceEquals(c.GetVisualParent(), this)) tab = c;
        }
        _pressed = tab;
        _pressAt = e.GetPosition(this);
    }

    private void OnTabMoved(object? sender, PointerEventArgs e)
    {
        if (_pressed is null) return;
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            // let go somewhere the row didn't hear of
            if (_dragging) EndDrag(commit: false);
            else _pressed = null;
            return;
        }
        var by = e.GetPosition(this) - _pressAt;
        if (!_dragging)
        {
            if (Math.Abs(by.X) + Math.Abs(by.Y) < DragStart || _tabs.Count < 2) return;
            // The tab keeps the pointer till it is let go, wherever it goes: its moves and its release still come up
            // through the row, and the tab itself sees the release (its pressed look ends there).
            e.Pointer.Capture(_pressed);
            _pressed.PointerCaptureLost += OnDragCaptureLost;
            _dragging = true;
            if (_pressed is TabItem tab) tab.IsSelected = true;   // a finger's press chooses a tab only when it lifts
            _pressed.ZIndex = 1;   // drawn over the tabs it passes
            // no tab's tooltip comes up under the pointer while it carries one (set on each tab: a tab takes inherited
            // values from the tab control, not from this row)
            foreach (var child in Children)
            {
                ToolTip.SetServiceEnabled(child, false);
                ToolTip.SetIsOpen(child, false);
            }
        }
        _dragBy = by;
        ShowDrag();
        e.Handled = true;
    }

    private void OnTabReleased(object? sender, PointerReleasedEventArgs e)
    {
        if (!_dragging)
        {
            _pressed = null;
            return;
        }
        e.Handled = true;
        EndDrag(commit: true);
        e.Pointer.Capture(null);
    }

    // The pointer was taken from the dragged tab (the window lost the input, another gesture took over): the tab goes
    // back where it was.
    private void OnDragCaptureLost(object? sender, PointerCaptureLostEventArgs e) => EndDrag(commit: false);

    // The dragged tab follows the pointer, inside the tabs' area. Where it would land: on the row under its middle, before
    // the first other tab whose middle is past its own (pinned tabs stay before the others). The other tabs show the
    // order it would make: the rows laid out again in that order, each tab moved there. Render transforms only: the
    // layout, and the order of the tabs, stay as they are until it is let go.
    private void ShowDrag()
    {
        int from = _pressed is null ? -1 : _tabs.IndexOf(_pressed);
        int n = _tabs.Count;
        if (from < 0 || _slots.Length != n || _rows == 0)
        {
            _dropAt = -1;
            return;
        }
        var home = new Point(_slots[from].X, RowTop(_slots[from].Row));
        double width = _slots[from].Width;
        double maxX = Math.Max(0, Bounds.Width - width), maxY = Math.Max(0, Bounds.Height - _rowHeight);
        var at = new Point(Math.Clamp(home.X + _dragBy.X, 0, maxX), Math.Clamp(home.Y + _dragBy.Y, 0, maxY));
        double midX = at.X + width / 2, midY = at.Y + _rowHeight / 2;
        int row = Math.Clamp((int)(midY / (_rowHeight + RowSpacing)), 0, _rows - 1);

        int to = -1, lastInRow = -1, k = 0;   // k: the index among the other tabs
        for (int i = 0; i < n; i++)
        {
            if (i == from) continue;
            var slot = _slots[i];
            if (slot.Row == row)
            {
                if (to < 0 && midX < slot.X + slot.Width / 2) to = k;
                lastInRow = k;
            }
            else if (slot.Row > row && to < 0 && lastInRow < 0) to = k;   // its row has no other tab: before the next row's first
            k++;
        }
        if (to < 0) to = lastInRow >= 0 ? lastInRow + 1 : k;
        int pinned = 0;
        foreach (var t in _tabs)
            if (t is NavTabItem { IsPinned: true }) pinned++;
        to = _pressed is NavTabItem { IsPinned: true } ? Math.Min(to, Math.Max(0, pinned - 1)) : Math.Max(to, pinned);
        _dropAt = Math.Clamp(to, 0, n - 1);

        var order = new List<int>(n);
        for (int i = 0; i < n; i++)
            if (i != from) order.Add(i);
        order.Insert(_dropAt, from);
        var widths = new double[n];
        for (int j = 0; j < n; j++) widths[j] = _slots[order[j]].Width;
        var places = new TabWrap.Slot[n];
        TabWrap.Wrap(widths, _room > 0 ? _room : double.PositiveInfinity, Spacing, places);
        for (int j = 0; j < n; j++)
        {
            int i = order[j];
            if (i == from) continue;
            Shift(_tabs[i], new Vector(places[j].X - _slots[i].X, RowTop(places[j].Row) - RowTop(_slots[i].Row)));
        }
        Shift(_tabs[from], at - home);
    }

    private static void Shift(Control child, Vector by)
    {
        if (by == default) child.RenderTransform = null;
        else if (child.RenderTransform is TranslateTransform move)
        {
            move.X = by.X;
            move.Y = by.Y;
        }
        else child.RenderTransform = new TranslateTransform(by.X, by.Y);
    }

    private void EndDrag(bool commit)
    {
        var tab = _pressed;
        bool dragged = _dragging;
        int from = tab is null ? -1 : _tabs.IndexOf(tab);
        Control? target = dragged && _dropAt >= 0 && _dropAt < _tabs.Count ? _tabs[_dropAt] : null;
        _pressed = null;
        _dragging = false;
        _dragBy = default;
        _dropAt = -1;
        if (!dragged || tab is null) return;
        tab.PointerCaptureLost -= OnDragCaptureLost;
        foreach (var child in Children)
        {
            Shift(child, default);
            child.ClearValue(ToolTip.ServiceEnabledProperty);
        }
        tab.ZIndex = 0;
        if (commit && from >= 0 && target is not null && !ReferenceEquals(target, tab))
            Reordered?.Invoke(tab, Children.IndexOf(target));
    }
}

/// <summary>
/// The top bar's tabs and the + after them: the tabs get the bar's width less the +'s on every row (so the + always fits
/// after the last tab), and the + sits right after the last tab, on the last row. The tabs stand on the bar's bottom
/// edge.
/// </summary>
public sealed class TabBarPanel : Panel
{
    protected override Size MeasureOverride(Size availableSize)
    {
        if (Children.Count < 2) return base.MeasureOverride(availableSize);
        Control tabs = Children[0], plus = Children[1];
        plus.Measure(availableSize);
        double reserve = plus.DesiredSize.Width;
        double room = double.IsInfinity(availableSize.Width) ? availableSize.Width : Math.Max(0, availableSize.Width - reserve);
        tabs.Measure(new Size(room, availableSize.Height));
        double end = (Strip?.LastRowEnd ?? tabs.DesiredSize.Width) + reserve;
        return new Size(Math.Max(tabs.DesiredSize.Width, end), Math.Max(tabs.DesiredSize.Height, plus.DesiredSize.Height));
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        if (Children.Count < 2) return base.ArrangeOverride(finalSize);
        Control tabs = Children[0], plus = Children[1];
        double top = Math.Max(0, finalSize.Height - tabs.DesiredSize.Height);
        tabs.Arrange(new Rect(0, top, tabs.DesiredSize.Width, tabs.DesiredSize.Height));
        var strip = Strip;
        double rowHeight = strip is { RowHeight: > 0 } s ? s.RowHeight : tabs.DesiredSize.Height;
        plus.Arrange(new Rect(strip?.LastRowEnd ?? tabs.DesiredSize.Width, top + (strip?.LastRowTop ?? 0),
                              plus.DesiredSize.Width, rowHeight));
        return finalSize;
    }

    private TabStripPanel? Strip => (Children[0] as ItemsPresenter)?.Panel as TabStripPanel;
}

/// <summary>
/// The inside of a tab: [glyph] label [close]. The close button's slot always counts in the tab's natural width, so a
/// tab is as wide whether the button shows or not, and nothing moves when the pointer crosses the bar. In a tab squeezed
/// below that width (a full bar) the label takes the slot as well while the button is hidden (a tab that is neither
/// chosen nor under the pointer), so more of its name stays readable.
/// </summary>
public sealed class TabRowPanel : Panel
{
    public static readonly StyledProperty<double> CloseSlotProperty =
        AvaloniaProperty.Register<TabRowPanel, double>(nameof(CloseSlot), 16);

    static TabRowPanel() => AffectsMeasure<TabRowPanel>(CloseSlotProperty);

    /// <summary>The width kept for the close button (the third child).</summary>
    public double CloseSlot { get => GetValue(CloseSlotProperty); set => SetValue(CloseSlotProperty, value); }

    protected override Size MeasureOverride(Size availableSize)
    {
        if (Children.Count != 3) return base.MeasureOverride(availableSize);
        Control icon = Children[0], label = Children[1], close = Children[2];
        double slot = CloseSlot;
        var unbounded = new Size(double.PositiveInfinity, availableSize.Height);
        icon.Measure(unbounded);
        close.Measure(new Size(slot, availableSize.Height));
        label.Measure(unbounded);
        double natural = icon.DesiredSize.Width + label.DesiredSize.Width + slot;
        if (natural > availableSize.Width)
        {
            // squeezed: the label trims to the room it has, which includes the slot while the button is hidden
            double room = availableSize.Width - icon.DesiredSize.Width - (close.IsVisible ? slot : 0);
            label.Measure(new Size(Math.Max(0, room), availableSize.Height));
        }
        double height = Math.Max(icon.DesiredSize.Height, Math.Max(label.DesiredSize.Height, close.DesiredSize.Height));
        return new Size(Math.Min(natural, availableSize.Width), height);
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        if (Children.Count != 3) return base.ArrangeOverride(finalSize);
        Control icon = Children[0], label = Children[1], close = Children[2];
        double slot = Math.Min(CloseSlot, finalSize.Width);
        double iconWidth = Math.Min(icon.DesiredSize.Width, finalSize.Width);
        icon.Arrange(new Rect(0, 0, iconWidth, finalSize.Height));
        // up to the slot; over it only as far as the label was measured to need (a squeezed tab, the button hidden)
        double beforeSlot = Math.Max(0, finalSize.Width - iconWidth - slot);
        double labelWidth = close.IsVisible ? beforeSlot
            : Math.Min(Math.Max(beforeSlot, label.DesiredSize.Width), Math.Max(0, finalSize.Width - iconWidth));
        label.Arrange(new Rect(iconWidth, 0, labelWidth, finalSize.Height));
        close.Arrange(new Rect(finalSize.Width - slot, 0, slot, finalSize.Height));
        return finalSize;
    }
}

/// <summary>Mobile drawer entry: a ListBoxItem (index-coupled to the page Carousel) plus page metadata.</summary>
public class NavListItem : ListBoxItem, INavInfo
{
    public static readonly StyledProperty<string?> GroupProperty =
        AvaloniaProperty.Register<NavListItem, string?>(nameof(Group));
    public static readonly StyledProperty<string?> TitleProperty =
        AvaloniaProperty.Register<NavListItem, string?>(nameof(Title));
    public static readonly StyledProperty<string?> SubtitleProperty =
        AvaloniaProperty.Register<NavListItem, string?>(nameof(Subtitle));

    public string? Group { get => GetValue(GroupProperty); set => SetValue(GroupProperty, value); }
    public string? Title { get => GetValue(TitleProperty); set => SetValue(TitleProperty, value); }
    public string? Subtitle { get => GetValue(SubtitleProperty); set => SetValue(SubtitleProperty, value); }

    protected override Type StyleKeyOverride => typeof(ListBoxItem);
}
