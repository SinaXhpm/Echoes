using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Echoes.Helpers;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Echoes.ViewModels;

/// <summary>
/// The Capture tool's second pane: what the packets add up to. The table answers "what went past"; this answers "who
/// talked to whom, and how much" — the conversations, the hosts and the protocols of the capture, and its traffic over
/// time (<see cref="PacketStats"/>).
/// <para>It is worked out from the packets the table shows, so the display filter narrows the statistics exactly as it
/// narrows the table and what Save writes. A hundred thousand packets take tens of milliseconds to add up, which is too
/// long for the UI thread, so each pass runs on the thread pool over a snapshot of the rows, at most once a second, and
/// only while the pane is on screen: a capture running behind the packet table (or behind another tool's tab) costs
/// nothing here.</para>
/// </summary>
public sealed partial class CaptureViewModel
{
    private const string PaneKey = "capture.pane", TableKey = "capture.traffic";

    /// <summary>The least time between two passes while a capture runs.</summary>
    private const int StatsMs = 1000;

    /// <summary>Which pane the card shows: 0 the packets, 1 the traffic.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowPacketTable))]
    [NotifyPropertyChangedFor(nameof(ShowTraffic))]
    private int _paneIndex;

    /// <summary>Which traffic table: 0 conversations, 1 endpoints, 2 protocols.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowConversations))]
    [NotifyPropertyChangedFor(nameof(ShowEndpoints))]
    [NotifyPropertyChangedFor(nameof(ShowProtocols))]
    [NotifyPropertyChangedFor(nameof(TableNote))]
    private int _tableIndex;

    public bool ShowPacketTable => PaneIndex == 0;
    public bool ShowTraffic => PaneIndex == 1;
    public bool ShowConversations => TableIndex == 0;
    public bool ShowEndpoints => TableIndex == 1;
    public bool ShowProtocols => TableIndex == 2;

    /// <summary>What the shown packets add up to: the totals and the chart's bars.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TableNote))]
    [NotifyPropertyChangedFor(nameof(ShowTrafficHint))]
    private TrafficStats _stats = TrafficStats.Empty;

    /// <summary>The busiest conversations, endpoints and protocols: one of the three tables is shown at a time.</summary>
    public RangeCollection<TrafficConversation> Conversations { get; } = new();
    public RangeCollection<TrafficEndpoint> Endpoints { get; } = new();
    public RangeCollection<TrafficProtocol> Protocols { get; } = new();

    /// <summary>How many rows the table has, and how many it is showing of them.</summary>
    public string TableNote
    {
        get
        {
            if (!Stats.HasPackets) return string.Empty;
            (int count, string one, string many) = TableIndex switch
            {
                1 => (Stats.EndpointCount, "endpoint", "endpoints"),
                2 => (Stats.ProtocolCount, "protocol", "protocols"),
                _ => (Stats.ConversationCount, "conversation", "conversations"),
            };
            string all = $"{PacketStats.Count(count)} {(count == 1 ? one : many)}";
            return count > PacketStats.MaxRows ? $"the busiest {PacketStats.MaxRows} of {all}" : all;
        }
    }

    /// <summary>Nothing to add up: the line in place of the tables says why.</summary>
    public bool ShowTrafficHint => !Stats.HasPackets;

    public string TrafficHint => _all.Count == 0
        ? (CanCapture ? "Capture something, or open a capture file." : "Open a capture file.")
        : "The filter shows no packets, so there is nothing to add up.";

    // ---- when a pass runs. _statsStale, _statsBusy, _statsLast, _pageShown: UI thread. ----
    private DispatcherTimer? _statsTimer;
    private bool _statsStale = true;      // the packets changed since the last pass
    private bool _statsBusy;              // a pass is on the thread pool
    private long _statsLast;              // when the last pass started (Environment.TickCount64)
    private int _statsRun;                // which pass's result is still wanted
    private PacketRecord[] _snap = Array.Empty<PacketRecord>();   // the snapshot buffer, reused (see BuildStats)
    private int _snapUsed;                // how much of it the last pass filled
    private bool _pageShown = true;       // the tool's page is on screen (ShownWatch)

    /// <summary>The traffic is being looked at right now: the pane is open and the page is on screen.</summary>
    private bool StatsLive => ShowTraffic && _pageShown;

    // (the constructor restores PaneKey and TableKey into the fields above, so opening the tool remembers nothing new)

    partial void OnPaneIndexChanged(int value)
    {
        Remember(PaneKey, value);
        PaceStats();
    }

    partial void OnTableIndexChanged(int value) => Remember(TableKey, value);

    // (a TabControl sets its index to -1 for a moment while its items are built: that is no choice of the user's)
    private void Remember(string key, int value)
    {
        if (value >= 0 && Store.Profile.GetInt(key, 0) != value) Store.Profile.SetSetting(key, value.ToString(Inv));
    }

    /// <summary>The view tells the tool whether its page can be seen (the tabs hide a page without closing it).</summary>
    public void SetPageShown(bool shown)
    {
        if (_pageShown == shown) return;
        _pageShown = shown;
        PaceStats();
    }

    /// <summary>There are no packets any more (cleared, or a new capture started): the tables empty at once, and a pass
    /// still running is no longer wanted.</summary>
    private void ResetStats()
    {
        _statsRun++;
        _statsStale = false;
        ReleaseSnapshot();
        if (Stats.HasPackets || Conversations.Count > 0) ApplyStats(TrafficStats.Empty);
    }

    /// <summary>Drops what the snapshot buffer still points at (its room is kept) once there is nothing to add up, so a
    /// finished capture's packets are not held by it. Never while a pass is reading the buffer.</summary>
    private void ReleaseSnapshot()
    {
        if (_statsBusy || _snapUsed == 0) return;
        Array.Clear(_snap, 0, _snapUsed);
        _snapUsed = 0;
    }

    // The packets changed (a batch arrived, the filter changed, a file was opened, everything was cleared). A pass runs
    // now if the pane is being looked at and the last one is old enough; otherwise the timer picks it up.
    private void InvalidateStats()
    {
        _statsStale = true;
        if (!StatsLive) return;
        if (Environment.TickCount64 - _statsLast >= StatsMs) BuildStats();
        else PaceStats();
    }

    // The timer runs only while the traffic is being looked at, and only while there is a capture to follow or a pass
    // owed: a pane left open on a finished capture wakes nobody.
    private void PaceStats()
    {
        bool wanted = StatsLive && (IsCapturing || _statsStale);
        if (wanted)
        {
            if (_statsTimer is null)
            {
                _statsTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher.UIThread)
                {
                    Interval = TimeSpan.FromMilliseconds(StatsMs),
                };
                _statsTimer.Tick += (_, _) =>
                {
                    if (_statsStale && StatsLive) BuildStats();
                    else if (!StatsLive || !IsCapturing) _statsTimer!.Stop();
                };
            }
            if (_statsStale && Environment.TickCount64 - _statsLast >= StatsMs) BuildStats();
            if (!_statsTimer.IsEnabled) _statsTimer.Start();
        }
        else _statsTimer?.Stop();
    }

    // Adds the shown packets up, off the UI thread. The rows are copied first: the capture keeps adding to them while
    // this runs.
    private void BuildStats()
    {
        if (_statsBusy) return;   // one pass at a time; the next tick takes what arrived meanwhile
        _statsStale = false;
        _statsLast = Environment.TickCount64;
        int run = ++_statsRun;
        if (Rows.Count == 0)
        {
            ReleaseSnapshot();
            ApplyStats(TrafficStats.Empty);
            return;
        }
        // The snapshot goes into one buffer that is reused: a fresh array a second over a hundred thousand rows is
        // 800 KB on the large object heap every pass, and collecting that is exactly the pause the capture must not
        // have. It doubles when it runs out, never grows to exactly what this pass needs: a running capture adds rows
        // between passes, so growing to fit would allocate again almost every second. Only one pass runs at a time
        // (_statsBusy), so nothing reads the buffer while this fills it. What a shrunk view leaves behind is cleared,
        // or the buffer would keep those packets alive.
        int count = Rows.Count;
        if (_snap.Length < count) _snap = new PacketRecord[Math.Max(Math.Max(count, 4096), _snap.Length * 2)];
        Rows.CopyTo(_snap, 0);
        if (count < _snapUsed) Array.Clear(_snap, count, _snapUsed - count);
        _snapUsed = count;
        var snapshot = new ArraySegment<PacketRecord>(_snap, 0, count);
        _statsBusy = true;
        _ = Task.Run(() => PacketStats.Build(snapshot)).ContinueWith(t => Dispatcher.UIThread.Post(() =>
        {
            _statsBusy = false;
            if (t.Status == TaskStatus.RanToCompletion && run == _statsRun) ApplyStats(t.Result);
            // The pass was dropped (cleared, or a new capture started, while it ran): its rows are gone from Rows, so
            // the reused buffer would be the only thing left holding those packets until some later pass.
            else ReleaseSnapshot();
        }), TaskScheduler.Default);
    }

    private void ApplyStats(TrafficStats stats)
    {
        Stats = stats;
        Conversations.ResetTo(stats.Conversations);
        Endpoints.ResetTo(stats.Endpoints);
        Protocols.ResetTo(stats.Protocols);
        OnPropertyChanged(nameof(TrafficHint));
    }

    /// <summary>The table shown, as text, for a report or a message.</summary>
    [RelayCommand]
    private async Task CopyTraffic()
    {
        if (!Stats.HasPackets) return;
        var sb = new StringBuilder(4096);
        sb.Append(Stats.PacketsText).Append(" packets · ").Append(Stats.BytesText).Append(" · ").Append(Stats.SecondsText)
          .Append(" · ").Append(Stats.AverageRateText).Append(" average · ").Append(Stats.PeakRateText).AppendLine(" peak");
        if (TableNote.Length > 0) sb.AppendLine(TableNote);
        sb.AppendLine();
        switch (TableIndex)
        {
            case 1:
                int address = Width(Endpoints.Select(e => e.Address), 7, 39), host = Width(Endpoints.Select(e => e.NameText), 4, 48);
                sb.Append("Address".PadRight(address)).Append("  ").Append("Name".PadRight(host))
                  .AppendLine("   Packets        Sent    Received");
                foreach (var e in Endpoints)
                    sb.Append(e.Address.PadRight(address)).Append("  ").Append(e.NameText.PadRight(host)).Append("  ")
                      .Append(e.PacketsText.PadLeft(8)).Append("  ").Append(e.BytesOutText.PadLeft(10)).Append("  ")
                      .AppendLine(e.BytesInText.PadLeft(10));
                break;
            case 2:
                int protocol = Width(Protocols.Select(t => t.Protocol), 8, 16);
                sb.Append("Protocol".PadRight(protocol)).AppendLine("   Packets         Bytes   Share");
                foreach (var t in Protocols)
                    sb.Append(t.Protocol.PadRight(protocol)).Append("  ").Append(t.PacketsText.PadLeft(8)).Append("  ")
                      .Append(t.BytesText.PadLeft(12)).Append("  ").AppendLine(t.ByteShareText.PadLeft(6));
                break;
            default:
                int a = Width(Conversations.Select(c => c.EndpointA), 10, 45), b = Width(Conversations.Select(c => c.EndpointB), 10, 45);
                sb.Append("Endpoint A".PadRight(a)).Append("  ").Append("Endpoint B".PadRight(b))
                  .AppendLine("  Protocol   Packets         Bytes           A→B           B→A         Rate");
                foreach (var c in Conversations)
                    sb.Append(c.EndpointA.PadRight(a)).Append("  ").Append(c.EndpointB.PadRight(b)).Append("  ")
                      .Append(c.Protocol.PadRight(8)).Append("  ").Append(c.PacketsText.PadLeft(8)).Append("  ")
                      .Append(c.BytesText.PadLeft(12)).Append("  ").Append(c.BytesAtoBText.PadLeft(12)).Append("  ")
                      .Append(c.BytesBtoAText.PadLeft(12)).Append("  ").AppendLine(c.RateText.PadLeft(11));
                break;
        }
        await ClipboardHelper.SetTextAsync(sb.ToString());
        SetStatus("The table was copied.", error: false);
    }

    // A column as wide as its widest value, within reason (one long IPv6 address mustn't push everything across).
    private static int Width(IEnumerable<string> values, int least, int most)
    {
        int width = least;
        foreach (string v in values) if (v.Length > width) width = Math.Min(v.Length, most);
        return width;
    }
}
