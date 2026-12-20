using System;
using System.Collections.Generic;
using System.Globalization;

namespace Echoes.Helpers;

/// <summary>Two endpoints that exchanged packets, with the traffic counted in each direction.</summary>
public sealed class TrafficConversation
{
    /// <summary>Identifies this conversation between two runs of <see cref="PacketStats.Build"/>, so a live table can
    /// keep its rows (and the scroll position) instead of being built again.</summary>
    public string Key { get; init; } = string.Empty;
    /// <summary>The endpoints, the lower address first, so both directions land in one conversation
    /// ("10.0.0.1:50000", "[2001:db8::1]:443", or a MAC address where the frame carries no IP).</summary>
    public string EndpointA { get; init; } = string.Empty;
    public string EndpointB { get; init; } = string.Empty;
    /// <summary>What the conversation carries: the most telling protocol seen in it ("TLS" for a TCP connection that
    /// began with a Client Hello), else its transport ("TCP", "UDP", "ICMP", "ARP").</summary>
    public string Protocol { get; internal set; } = string.Empty;
    public long PacketsAtoB { get; internal set; }
    public long PacketsBtoA { get; internal set; }
    public long BytesAtoB { get; internal set; }
    public long BytesBtoA { get; internal set; }
    /// <summary>Seconds (as the packet table counts them) of the first and the last packet of this conversation.</summary>
    public double FirstSeconds { get; internal set; }
    public double LastSeconds { get; internal set; }

    public long Packets => PacketsAtoB + PacketsBtoA;
    public long Bytes => BytesAtoB + BytesBtoA;
    /// <summary>How long it went on; 0 for a conversation of one packet.</summary>
    public double Seconds => Math.Max(0, LastSeconds - FirstSeconds);
    /// <summary>Its traffic over the time it went on; 0 where that is one instant.</summary>
    public double BitsPerSecond => Seconds > 0 ? Bytes * 8 / Seconds : 0;

    public string PacketsText => PacketStats.Count(Packets);
    public string BytesText => PacketStats.Size(Bytes);
    public string BytesAtoBText => PacketStats.Size(BytesAtoB);
    public string BytesBtoAText => PacketStats.Size(BytesBtoA);
    public string SecondsText => PacketStats.Span(Seconds);
    public string RateText => Seconds > 0 ? PacketStats.Rate(BitsPerSecond) : "—";

    // the colour of the Protocol cell, as in the packet table
    public bool ToneNames => PacketStats.IsNames(Protocol);
    public bool ToneSecure => PacketStats.IsSecure(Protocol);
    public bool ToneControl => PacketStats.IsControl(Protocol);
}

/// <summary>One address the capture saw, with what it sent and what it received.</summary>
public sealed class TrafficEndpoint
{
    /// <inheritdoc cref="TrafficConversation.Key"/>
    public string Key { get; init; } = string.Empty;
    /// <summary>The address ("10.0.0.1", "2001:db8::1", or a MAC address for a frame that carries no IP).</summary>
    public string Address { get; init; } = string.Empty;
    /// <summary>A name this host was asked for by its own address: the server name of a TLS Client Hello, the Host
    /// header of an HTTP request. A name out of a DNS question belongs to neither end, so it is left out.</summary>
    public string? Name { get; internal set; }
    public long PacketsOut { get; internal set; }
    public long PacketsIn { get; internal set; }
    public long BytesOut { get; internal set; }
    public long BytesIn { get; internal set; }

    public long Packets => PacketsOut + PacketsIn;
    public long Bytes => BytesOut + BytesIn;

    public string NameText => Name ?? "—";
    public string PacketsText => PacketStats.Count(Packets);
    public string BytesText => PacketStats.Size(Bytes);
    public string BytesOutText => PacketStats.Size(BytesOut);
    public string BytesInText => PacketStats.Size(BytesIn);
}

/// <summary>One protocol, as the packet table names it, and its share of the capture.</summary>
public sealed class TrafficProtocol
{
    /// <inheritdoc cref="TrafficConversation.Key"/>
    public string Key => Protocol;
    public string Protocol { get; init; } = string.Empty;
    public long Packets { get; internal set; }
    public long Bytes { get; internal set; }
    /// <summary>Its share of all the bytes, 0 to 1.</summary>
    public double ByteShare { get; internal set; }
    /// <summary>Its share of all the packets, 0 to 1.</summary>
    public double PacketShare { get; internal set; }

    public string PacketsText => PacketStats.Count(Packets);
    public string BytesText => PacketStats.Size(Bytes);
    public string ByteShareText => PacketStats.Share(ByteShare);
    public string PacketShareText => PacketStats.Share(PacketShare);

    public bool ToneNames => PacketStats.IsNames(Protocol);
    public bool ToneSecure => PacketStats.IsSecure(Protocol);
    public bool ToneControl => PacketStats.IsControl(Protocol);
}

/// <summary>What a set of packets adds up to: <see cref="PacketStats.Build"/>.</summary>
public sealed class TrafficStats
{
    public static readonly TrafficStats Empty = new();

    /// <summary>The busiest conversations, endpoints and protocols first (by bytes), at most
    /// <see cref="PacketStats.MaxRows"/> of each; the Count properties say how many there are in all.</summary>
    public IReadOnlyList<TrafficConversation> Conversations { get; init; } = Array.Empty<TrafficConversation>();
    public IReadOnlyList<TrafficEndpoint> Endpoints { get; init; } = Array.Empty<TrafficEndpoint>();
    public IReadOnlyList<TrafficProtocol> Protocols { get; init; } = Array.Empty<TrafficProtocol>();

    public int ConversationCount { get; init; }
    public int EndpointCount { get; init; }
    public int ProtocolCount { get; init; }

    public long Packets { get; init; }
    /// <summary>Bytes on the wire (not what a short snapshot length captured of them).</summary>
    public long Bytes { get; init; }
    /// <summary>From the first packet to the last.</summary>
    public double Seconds { get; init; }

    /// <summary>Bytes per time bucket, oldest first: the bars of the traffic chart.</summary>
    public IReadOnlyList<long> Series { get; init; } = Array.Empty<long>();
    /// <summary>How long one bucket of <see cref="Series"/> is; 0 when everything arrived in one instant.</summary>
    public double BucketSeconds { get; init; }

    /// <summary>The whole traffic over the whole time.</summary>
    public double AverageBitsPerSecond => Seconds > 0 ? Bytes * 8 / Seconds : 0;
    /// <summary>The busiest bucket of <see cref="Series"/>, as a rate.</summary>
    public double PeakBitsPerSecond { get; init; }

    public bool HasPackets => Packets > 0;

    public string PacketsText => PacketStats.Count(Packets);
    public string BytesText => PacketStats.Size(Bytes);
    public string SecondsText => PacketStats.Span(Seconds);
    public string AverageRateText => Seconds > 0 ? PacketStats.Rate(AverageBitsPerSecond) : "—";
    public string PeakRateText => PeakBitsPerSecond > 0 ? PacketStats.Rate(PeakBitsPerSecond) : "—";

    /// <summary>The one line over the chart: how much, over how long, how fast.</summary>
    public string SummaryText => !HasPackets ? string.Empty
        : $"{PacketsText} packet{(Packets == 1 ? string.Empty : "s")} · {BytesText}"
          + (Seconds > 0 ? $" · {SecondsText} · {AverageRateText} average · {PeakRateText} peak" : string.Empty);
    /// <summary>What one bar of the chart stands for, for the line under it.</summary>
    public string BucketText => BucketSeconds > 0 ? $"one bar = {PacketStats.Span(BucketSeconds)}" : string.Empty;
}

/// <summary>
/// What a capture adds up to, for the Capture tool's Traffic pane: who talked to whom
/// (<see cref="TrafficConversation"/>), which hosts were involved (<see cref="TrafficEndpoint"/>), what the packets were
/// (<see cref="TrafficProtocol"/>), and how the traffic was spread over time (<see cref="TrafficStats.Series"/>).
/// <para>It is given the packets the table shows, so the display filter decides what is measured, as it decides what
/// Save writes. Nothing here reads a packet's bytes again: it adds up what <see cref="PacketDecoder.Summarize"/>
/// already read, so a hundred thousand packets are counted in a few tens of milliseconds — off the UI thread, because
/// even that is too long for a frame.</para>
/// <para>Both directions of a conversation land in one row: its two endpoints are put in a fixed order (the lower
/// address first), and each packet is counted towards A → B or B → A. Endpoints are addresses alone, so one host's
/// many ports are one row; a frame with no IP header (spanning tree, LLDP) is counted between its MAC addresses, and
/// an ARP packet between the addresses it asks about, which is where the filter looks for them too.</para>
/// <para>Bounded: at most <see cref="MaxKeys"/> conversations and endpoints are followed (a port scan would otherwise
/// make one per port), and at most <see cref="MaxRows"/> of each are returned.</para>
/// </summary>
public static class PacketStats
{
    /// <summary>The most rows of each table that <see cref="Build"/> returns (the busiest ones).</summary>
    public const int MaxRows = 500;
    /// <summary>The most conversations or endpoints followed at once.</summary>
    public const int MaxKeys = 20_000;
    /// <summary>The bars of the traffic chart.</summary>
    public const int Buckets = 120;

    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    // What a conversation is over: the IP protocol number, so TCP and UDP between the same pair are two rows, or one of
    // these two (past every protocol number, so they can't be taken for one).
    private const ushort ArpKind = 256, MacKind = 257;

    private readonly record struct ConvKey(IpKey A, ushort PortA, IpKey B, ushort PortB, ushort Kind);
    private readonly record struct HostKey(IpKey Address, bool IsMac);

    /// <summary>Adds <paramref name="packets"/> up. They are read, never changed, so this runs on the thread pool while
    /// the capture goes on.</summary>
    public static TrafficStats Build(IReadOnlyList<PacketRecord> packets)
    {
        if (packets.Count == 0) return TrafficStats.Empty;

        var conversations = new Dictionary<ConvKey, TrafficConversation>();
        var endpoints = new Dictionary<HostKey, TrafficEndpoint>();
        var protocols = new Dictionary<string, TrafficProtocol>(StringComparer.Ordinal);
        var addressText = new Dictionary<IpKey, string>();   // an address is written out once, not once per packet

        long totalBytes = 0;
        double first = double.MaxValue, last = double.MinValue;

        foreach (var p in packets)
        {
            long bytes = Length(p);
            totalBytes += bytes;
            if (p.Seconds < first) first = p.Seconds;
            if (p.Seconds > last) last = p.Seconds;

            string label = p.Protocol.Length > 0 ? p.Protocol : "?";
            if (!protocols.TryGetValue(label, out var protocol))
                protocols[label] = protocol = new TrafficProtocol { Protocol = label };
            protocol.Packets++;
            protocol.Bytes += bytes;

            // Who the two ends are: the IP addresses where there are any (an ARP packet's are the ones it asks about),
            // else the MAC addresses of the frame. A link type that gives neither (Linux cooked capture) has no row.
            bool mac = !p.HasIp && p.HasMac && p.Source.Length > 0 && p.Destination.Length > 0;
            if (!p.HasIp && !mac) continue;
            var src = p.HasIp ? p.Src : new IpKey(0, p.SrcMac, false);
            var dst = p.HasIp ? p.Dst : new IpKey(0, p.DstMac, false);
            bool ports = p.L4 is PacketL4.Tcp or PacketL4.Udp;
            ushort srcPort = ports ? p.SrcPort : (ushort)0, dstPort = ports ? p.DstPort : (ushort)0;
            ushort kind = mac ? MacKind : p.L3 == PacketL3.Arp ? ArpKind : p.IpProto;

            // one row for both directions: the lower end is A, and this packet goes A → B or B → A
            bool forward = Order(src, srcPort, dst, dstPort) <= 0;
            var key = forward ? new ConvKey(src, srcPort, dst, dstPort, kind) : new ConvKey(dst, dstPort, src, srcPort, kind);
            if (conversations.TryGetValue(key, out var conversation))
            {
                if (p.Seconds < conversation.FirstSeconds) conversation.FirstSeconds = p.Seconds;
                if (p.Seconds > conversation.LastSeconds) conversation.LastSeconds = p.Seconds;
                // the transport is what the first packet said; a later one that names what rides on it (TLS, HTTP,
                // DNS) is what the row is about
                if (Transport(p) != label && conversation.Protocol == Transport(p)) conversation.Protocol = label;
            }
            else if (conversations.Count < MaxKeys)
            {
                string srcText = Text(addressText, src, mac ? p.Source : null);
                string dstText = Text(addressText, dst, mac ? p.Destination : null);
                if (ports)
                {
                    srcText = WithPort(srcText, p.SrcPort, src.V6);
                    dstText = WithPort(dstText, p.DstPort, dst.V6);
                }
                conversations[key] = conversation = new TrafficConversation
                {
                    Key = $"{kind}|{(forward ? srcText : dstText)}|{(forward ? dstText : srcText)}",
                    EndpointA = forward ? srcText : dstText,
                    EndpointB = forward ? dstText : srcText,
                    Protocol = label,
                    FirstSeconds = p.Seconds,
                    LastSeconds = p.Seconds,
                };
            }
            else conversation = null;

            if (conversation is not null)
            {
                if (forward) { conversation.PacketsAtoB++; conversation.BytesAtoB += bytes; }
                else { conversation.PacketsBtoA++; conversation.BytesBtoA += bytes; }
            }

            var sender = Host(endpoints, addressText, new HostKey(src, mac), mac ? p.Source : null);
            if (sender is not null) { sender.PacketsOut++; sender.BytesOut += bytes; }
            var receiver = Host(endpoints, addressText, new HostKey(dst, mac), mac ? p.Destination : null);
            if (receiver is not null)
            {
                receiver.PacketsIn++;
                receiver.BytesIn += bytes;
                // the name in a Client Hello or an HTTP request is the name of the host it is sent to
                if (receiver.Name is null && p.Name is { Length: > 0 } name && p.Protocol is "TLS" or "HTTP") receiver.Name = name;
            }
        }

        double span = last > first ? last - first : 0;
        var series = Spread(packets, first, span, out double bucketSeconds, out long busiest);

        foreach (var protocol in protocols.Values)
        {
            protocol.ByteShare = totalBytes > 0 ? (double)protocol.Bytes / totalBytes : 0;
            protocol.PacketShare = (double)protocol.Packets / packets.Count;
        }

        return new TrafficStats
        {
            Conversations = Top(conversations.Values, conversations.Count, c => c.Bytes, c => c.EndpointA),
            Endpoints = Top(endpoints.Values, endpoints.Count, e => e.Bytes, e => e.Address),
            Protocols = Top(protocols.Values, protocols.Count, t => t.Bytes, t => t.Protocol),
            ConversationCount = conversations.Count,
            EndpointCount = endpoints.Count,
            ProtocolCount = protocols.Count,
            Packets = packets.Count,
            Bytes = totalBytes,
            Seconds = span,
            Series = series,
            BucketSeconds = bucketSeconds,
            PeakBitsPerSecond = bucketSeconds > 0 ? busiest * 8 / bucketSeconds : 0,
        };
    }

    /// <summary>The bytes of a packet as they were on the wire (a capture may hold fewer of them).</summary>
    private static long Length(PacketRecord p) => p.WireLength > 0 ? p.WireLength : p.Data.Length;

    // The bytes of every bucket of the chart. A second pass over the packets, because how long a bucket is follows from
    // the whole capture's span, which is known only once they have all been seen.
    private static long[] Spread(IReadOnlyList<PacketRecord> packets, double first, double span,
                                 out double bucketSeconds, out long busiest)
    {
        busiest = 0;
        if (span <= 0)
        {
            // one instant (a single packet, or several with the same timestamp): one bar, and no rate to tell
            bucketSeconds = 0;
            long all = 0;
            foreach (var p in packets) all += Length(p);
            return new[] { all };
        }
        bucketSeconds = span / Buckets;
        var series = new long[Buckets];
        foreach (var p in packets)
        {
            int at = (int)((p.Seconds - first) / bucketSeconds);
            if (at < 0) at = 0;
            else if (at >= Buckets) at = Buckets - 1;   // the last packet sits exactly on the end
            series[at] += Length(p);
        }
        foreach (long bucket in series) if (bucket > busiest) busiest = bucket;
        return series;
    }

    // The busiest rows first, and alphabetically where two are equally busy (so a table doesn't shuffle between two
    // runs of Build over almost the same packets).
    private static IReadOnlyList<T> Top<T>(IEnumerable<T> rows, int count, Func<T, long> bytes, Func<T, string> name)
    {
        var all = new List<T>(count);
        all.AddRange(rows);
        all.Sort((x, y) =>
        {
            int by = bytes(y).CompareTo(bytes(x));
            return by != 0 ? by : string.CompareOrdinal(name(x), name(y));
        });
        if (all.Count > MaxRows) all.RemoveRange(MaxRows, all.Count - MaxRows);
        return all;
    }

    private static TrafficEndpoint? Host(Dictionary<HostKey, TrafficEndpoint> endpoints,
                                         Dictionary<IpKey, string> addressText, HostKey key, string? given)
    {
        if (endpoints.TryGetValue(key, out var endpoint)) return endpoint;
        if (endpoints.Count >= MaxKeys) return null;
        string address = Text(addressText, key.Address, given);
        endpoints[key] = endpoint = new TrafficEndpoint { Key = (key.IsMac ? "mac|" : "ip|") + address, Address = address };
        return endpoint;
    }

    // An address as text: the one the table already shows where there is one (a MAC address), else the IP written out
    // once and kept.
    private static string Text(Dictionary<IpKey, string> cache, IpKey address, string? given)
    {
        if (given is { Length: > 0 }) return given;
        if (cache.TryGetValue(address, out string? text)) return text;
        cache[address] = text = address.ToAddress().ToString();
        return text;
    }

    private static string WithPort(string address, ushort port, bool v6)
        => v6 ? $"[{address}]:{port.ToString(Inv)}" : $"{address}:{port.ToString(Inv)}";

    // The transport a packet belongs to, which is what a conversation is called until something more telling is seen
    // in it.
    private static string Transport(PacketRecord p) => p.L4 switch
    {
        PacketL4.Tcp => "TCP",
        PacketL4.Udp => "UDP",
        PacketL4.Icmp => "ICMP",
        PacketL4.Icmp6 => "ICMPv6",
        _ => p.Protocol,
    };

    // Puts the two ends of a conversation in a fixed order: IPv4 before IPv6, then by address, then by port.
    private static int Order(IpKey a, ushort portA, IpKey b, ushort portB)
    {
        if (a.V6 != b.V6) return a.V6 ? 1 : -1;
        if (a.Hi != b.Hi) return a.Hi < b.Hi ? -1 : 1;
        if (a.Lo != b.Lo) return a.Lo < b.Lo ? -1 : 1;
        return portA.CompareTo(portB);
    }

    // ------------------------------------------------------------------ the colour of a protocol

    /// <summary>Name lookups (the packet table's blue).</summary>
    public static bool IsNames(string protocol) => protocol is "DNS" or "mDNS" or "LLMNR" or "NBNS";
    /// <summary>Encrypted sessions.</summary>
    public static bool IsSecure(string protocol) => protocol is "TLS" or "QUIC" or "SSH" or "WireGuard" or "IPsec";
    /// <summary>The network talking about itself.</summary>
    public static bool IsControl(string protocol)
        => protocol is "ARP" or "ICMP" or "ICMPv6" or "DHCP" or "DHCPv6" or "IGMP" or "STP" or "LLC";

    // ------------------------------------------------------------------ the numbers as text

    /// <summary>A count with thousands separators.</summary>
    public static string Count(long value) => value.ToString("N0", Inv);

    /// <summary>Bytes, as the rest of the app writes them.</summary>
    public static string Size(long bytes)
        => bytes >= 1024L * 1024 * 1024 ? (bytes / (1024.0 * 1024 * 1024)).ToString("0.0", Inv) + " GB"
         : bytes >= 1024 * 1024 ? (bytes / (1024.0 * 1024)).ToString("0.0", Inv) + " MB"
         : bytes >= 1024 ? (bytes / 1024.0).ToString("0.0", Inv) + " KB"
         : bytes.ToString(Inv) + " B";

    /// <summary>A rate, in the units a network is talked about in (bits, not bytes).</summary>
    public static string Rate(double bitsPerSecond)
        => bitsPerSecond >= 1_000_000_000 ? (bitsPerSecond / 1_000_000_000).ToString("0.0", Inv) + " Gbps"
         : bitsPerSecond >= 1_000_000 ? (bitsPerSecond / 1_000_000).ToString("0.0", Inv) + " Mbps"
         : bitsPerSecond >= 1_000 ? (bitsPerSecond / 1_000).ToString("0.0", Inv) + " kbps"
         : bitsPerSecond.ToString("0", Inv) + " bps";

    /// <summary>A length of time, close enough to read at a glance: microseconds to minutes.</summary>
    public static string Span(double seconds)
        => seconds >= 60 ? $"{(int)(seconds / 60)} min {(seconds % 60).ToString("0", Inv)} s"
         : seconds >= 1 ? seconds.ToString("0.00", Inv) + " s"
         : seconds >= 0.001 ? (seconds * 1000).ToString("0.0", Inv) + " ms"
         : seconds > 0 ? (seconds * 1_000_000).ToString("0", Inv) + " µs"
         : "0 s";

    /// <summary>A share of the whole, 0 to 1, as a percentage.</summary>
    public static string Share(double share)
        => share >= 0.0995 ? (share * 100).ToString("0", Inv) + "%"
         : share > 0 ? (share * 100).ToString("0.0", Inv) + "%"
         : "0%";
}
