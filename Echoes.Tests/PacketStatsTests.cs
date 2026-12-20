using Echoes.Helpers;
using Echoes.Tests.Support;

namespace Echoes.Tests;

/// <summary>
/// What a capture adds up to (the Capture tool's Traffic pane): the conversations, the endpoints, the protocols and the
/// traffic over time of a set of packets. Mostly over the six sample packets of <see cref="Frames.Samples"/>
/// (1 TCP SYN to :443, 2 DNS query, 3 ARP request, 4 ICMP echo, 5 HTTP over IPv6, 6 TLS Client Hello to :443).
/// </summary>
public class PacketStatsTests
{
    private static readonly List<PacketRecord> Samples = Frames.Samples();

    private static PacketRecord Tcp(string src, string dst, ushort sourcePort, ushort destPort, byte flags = Frames.Syn,
                                    byte[]? payload = null, long number = 1, double seconds = 0, int? wireLength = null)
    {
        var p = Frames.Record(Frames.Ethernet(Frames.EtherIpv4, Frames.Ipv4(src, dst, 6, Frames.Tcp(sourcePort, destPort, flags, payload))),
                              number: number, wireLength: wireLength);
        p.Seconds = seconds;
        return p;
    }

    private static TrafficConversation Only(TrafficStats stats)
    {
        Assert.Equal(1, stats.ConversationCount);
        return stats.Conversations[0];
    }

    private static TrafficEndpoint Endpoint(TrafficStats stats, string address)
        => Assert.Single(stats.Endpoints.Where(e => e.Address == address));

    // ------------------------------------------------------------------ the whole capture

    [Fact]
    public void NoPacketsAddUpToNothing()
    {
        var stats = PacketStats.Build(Array.Empty<PacketRecord>());
        Assert.False(stats.HasPackets);
        Assert.Equal(0, stats.Packets);
        Assert.Empty(stats.Conversations);
        Assert.Empty(stats.Endpoints);
        Assert.Empty(stats.Protocols);
        Assert.Empty(stats.Series);
    }

    [Fact]
    public void EveryPacketIsCountedOnce()
    {
        var stats = PacketStats.Build(Samples);
        Assert.True(stats.HasPackets);
        Assert.Equal(6, stats.Packets);
        Assert.Equal(Samples.Sum(p => (long)p.WireLength), stats.Bytes);
        // the six samples are six different exchanges
        Assert.Equal(6, stats.ConversationCount);
        Assert.Equal(6, stats.Conversations.Sum(c => c.Packets));
        Assert.Equal(stats.Bytes, stats.Conversations.Sum(c => c.Bytes));
    }

    [Fact]
    public void BytesAreTheOnesOnTheWire()
    {
        // a capture that kept 60 bytes of a 1500-byte packet still counts 1500 (the snapshot length is not the traffic)
        var p = Tcp("10.0.0.1", "10.0.0.2", 1000, 2000, wireLength: 1500);
        var stats = PacketStats.Build(new[] { p });
        Assert.Equal(1500, stats.Bytes);
        Assert.Equal(1500, Only(stats).Bytes);
        Assert.Equal(1500, Endpoint(stats, "10.0.0.1").BytesOut);
    }

    // ------------------------------------------------------------------ conversations

    [Fact]
    public void BothDirectionsOfAnExchangeAreOneRow()
    {
        var stats = PacketStats.Build(new[]
        {
            Tcp("10.0.0.1", "10.0.0.2", 50000, 443, number: 1, wireLength: 100),
            Tcp("10.0.0.2", "10.0.0.1", 443, 50000, Frames.Syn | Frames.Ack, number: 2, wireLength: 60),
        });
        var c = Only(stats);
        Assert.Equal("10.0.0.1:50000", c.EndpointA);
        Assert.Equal("10.0.0.2:443", c.EndpointB);
        Assert.Equal(1, c.PacketsAtoB);
        Assert.Equal(1, c.PacketsBtoA);
        Assert.Equal(100, c.BytesAtoB);
        Assert.Equal(60, c.BytesBtoA);
        Assert.Equal(160, c.Bytes);
        Assert.Equal(2, c.Packets);
    }

    [Fact]
    public void TheLowerAddressIsAlwaysEndpointA()
    {
        // whichever way round the first packet went, the row reads the same
        var one = Only(PacketStats.Build(new[] { Tcp("10.0.0.1", "10.0.0.2", 50000, 443) }));
        var other = Only(PacketStats.Build(new[] { Tcp("10.0.0.2", "10.0.0.1", 443, 50000) }));
        Assert.Equal("10.0.0.1:50000", one.EndpointA);
        Assert.Equal(one.EndpointA, other.EndpointA);
        Assert.Equal(one.EndpointB, other.EndpointB);
        Assert.Equal(one.Key, other.Key);
    }

    [Fact]
    public void TcpAndUdpBetweenTheSamePortsAreTwoRows()
    {
        var udp = Frames.Record(Frames.Ethernet(Frames.EtherIpv4,
            Frames.Ipv4("10.0.0.1", "10.0.0.2", 17, Frames.Udp(1000, 2000, new byte[8]))), number: 2);
        var stats = PacketStats.Build(new[] { Tcp("10.0.0.1", "10.0.0.2", 1000, 2000), udp });
        Assert.Equal(2, stats.ConversationCount);
    }

    [Fact]
    public void OneHostsPortsAreOneEndpointButManyConversations()
    {
        var stats = PacketStats.Build(new[]
        {
            Tcp("10.0.0.1", "10.0.0.2", 50000, 443, number: 1),
            Tcp("10.0.0.1", "10.0.0.2", 50001, 443, number: 2),
        });
        Assert.Equal(2, stats.ConversationCount);
        Assert.Equal(2, stats.EndpointCount);
        Assert.Equal(2, Endpoint(stats, "10.0.0.1").PacketsOut);
    }

    [Fact]
    public void AConversationIsNamedAfterWhatItCarries()
    {
        // the handshake says TCP, the Client Hello says TLS: the row is about TLS
        var hello = Tcp("10.0.0.9", "1.1.1.1", 50001, 443, Frames.Psh | Frames.Ack, Frames.ClientHello("one.one.one.one"), number: 2);
        Assert.Equal("TLS", hello.Protocol);
        Assert.Equal("TLS", Only(PacketStats.Build(new[] { Tcp("10.0.0.9", "1.1.1.1", 50001, 443), hello })).Protocol);
        // and a plain segment afterwards doesn't take the name away again
        var ack = Tcp("1.1.1.1", "10.0.0.9", 443, 50001, Frames.Ack, number: 3);
        Assert.Equal("TCP", ack.Protocol);
        Assert.Equal("TLS", Only(PacketStats.Build(new[] { hello, ack })).Protocol);
    }

    [Fact]
    public void ArpIsCountedBetweenTheAddressesItAsksAbout()
    {
        var arp = Samples[2];
        var stats = PacketStats.Build(new[] { arp });
        var c = Only(stats);
        Assert.Equal("ARP", c.Protocol);
        Assert.Equal("192.168.1.1", c.EndpointA);          // the address asked about
        Assert.Equal("192.168.1.20", c.EndpointB);         // the one asking
        Assert.Equal(2, stats.EndpointCount);
        Assert.Equal(1, Endpoint(stats, "192.168.1.20").PacketsOut);
    }

    [Fact]
    public void AFrameWithNoIpIsCountedBetweenItsMacAddresses()
    {
        // LLDP: an Ethernet frame the decoder reads no addresses out of, so the MAC addresses are the two ends
        var lldp = Frames.Record(Frames.Ethernet(Frames.MacB, Frames.MacA, 0x88CC, new byte[] { 2, 7, 4, 1, 2, 3, 4, 5, 6, 7, 0, 0 }));
        Assert.False(lldp.HasIp);
        var stats = PacketStats.Build(new[] { lldp });
        var c = Only(stats);
        Assert.Equal(new[] { lldp.Destination, lldp.Source }.OrderBy(a => a, StringComparer.Ordinal),
                     new[] { c.EndpointA, c.EndpointB }.OrderBy(a => a, StringComparer.Ordinal));
        Assert.Equal(2, stats.EndpointCount);
    }

    [Fact]
    public void AnIpv6EndpointKeepsItsPortReadable()
    {
        var http = Samples[4];
        var c = PacketStats.Build(new[] { http }).Conversations[0];
        Assert.Equal("[2001:db8::1]:1234", c.EndpointA);
        Assert.Equal("[2001:db8::2]:80", c.EndpointB);
    }

    [Fact]
    public void TheBusiestConversationsComeFirst()
    {
        var stats = PacketStats.Build(new[]
        {
            Tcp("10.0.0.1", "10.0.0.2", 1000, 80, number: 1, wireLength: 100),
            Tcp("10.0.0.1", "10.0.0.3", 1001, 80, number: 2, wireLength: 900),
            Tcp("10.0.0.1", "10.0.0.4", 1002, 80, number: 3, wireLength: 400),
        });
        Assert.Equal(new long[] { 900, 400, 100 }, stats.Conversations.Select(c => c.Bytes));
        Assert.Equal("10.0.0.1", stats.Endpoints[0].Address);   // it sent all 1,400 bytes, so it leads the hosts
        Assert.Equal("10.0.0.3", stats.Endpoints[1].Address);   // then the one that received the most of them
    }

    [Fact]
    public void OnlyTheBusiestRowsAreKeptButAllAreCounted()
    {
        var packets = new List<PacketRecord>();
        for (int i = 0; i < PacketStats.MaxRows + 100; i++)
            packets.Add(Tcp("10.0.0.1", $"10.1.{i / 256}.{i % 256}", 1000, 80, number: i + 1, wireLength: 60 + i));
        var stats = PacketStats.Build(packets);
        Assert.Equal(PacketStats.MaxRows + 100, stats.ConversationCount);
        Assert.Equal(PacketStats.MaxRows, stats.Conversations.Count);
        Assert.Equal(60 + PacketStats.MaxRows + 99, stats.Conversations[0].Bytes);   // the heaviest packet of all
        Assert.Equal(packets.Sum(p => (long)p.WireLength), stats.Bytes);             // the totals still cover everything
    }

    // ------------------------------------------------------------------ endpoints

    [Fact]
    public void AnEndpointCountsWhatItSentAndWhatItReceived()
    {
        var stats = PacketStats.Build(Samples);
        Assert.Equal(9, stats.EndpointCount);   // the samples' nine addresses
        var host = Endpoint(stats, "10.0.0.1");
        Assert.Equal(2, host.PacketsOut);       // the SYN and the DNS query
        Assert.Equal(1, host.PacketsIn);        // the ICMP echo
        Assert.Equal(3, host.Packets);
        Assert.Equal(Samples[0].WireLength + Samples[1].WireLength, host.BytesOut);
        Assert.Equal(Samples[3].WireLength, host.BytesIn);
    }

    [Fact]
    public void ANameComesFromATlsOrHttpRequestAndNotFromADnsQuestion()
    {
        var stats = PacketStats.Build(Samples);
        Assert.Equal("one.one.one.one", Endpoint(stats, "1.1.1.1").Name);   // the TLS server name
        Assert.Equal("test.example", Endpoint(stats, "2001:db8::2").Name);  // the HTTP Host header
        Assert.Null(Endpoint(stats, "8.8.8.8").Name);                       // example.com is not the name of 8.8.8.8
        Assert.Null(Endpoint(stats, "10.0.0.9").Name);                      // nor of the host that asked
        Assert.Equal("—", Endpoint(stats, "8.8.8.8").NameText);
    }

    // ------------------------------------------------------------------ protocols

    [Fact]
    public void ProtocolsAreTalliedAsTheTableNamesThem()
    {
        var stats = PacketStats.Build(Samples);
        Assert.Equal(new[] { "ARP", "DNS", "HTTP", "ICMP", "TCP", "TLS" }, stats.Protocols.Select(t => t.Protocol).OrderBy(t => t, StringComparer.Ordinal));
        Assert.All(stats.Protocols, t => Assert.Equal(1, t.Packets));
        Assert.Equal(stats.Bytes, stats.Protocols.Sum(t => t.Bytes));
        Assert.Equal(1.0, stats.Protocols.Sum(t => t.PacketShare), 6);
        Assert.Equal(1.0, stats.Protocols.Sum(t => t.ByteShare), 6);
    }

    [Fact]
    public void AProtocolsShareIsOfTheBytesAndOfThePackets()
    {
        var stats = PacketStats.Build(new[]
        {
            Tcp("10.0.0.1", "10.0.0.2", 1000, 80, number: 1, wireLength: 300),
            Tcp("10.0.0.1", "10.0.0.2", 1000, 80, Frames.Ack, number: 2, wireLength: 100),
            Frames.Record(Frames.Ethernet(Frames.EtherIpv4, Frames.Ipv4("10.0.0.1", "8.8.8.8", 17,
                Frames.Udp(5000, 53, Frames.DnsQuery(1, "example.com", 1)))), number: 3, wireLength: 100),
        });
        var tcp = Assert.Single(stats.Protocols.Where(t => t.Protocol == "TCP"));
        Assert.Equal(2, tcp.Packets);
        Assert.Equal(400, tcp.Bytes);
        Assert.Equal(0.8, tcp.ByteShare, 6);
        Assert.Equal("80%", tcp.ByteShareText);
        Assert.Equal(2.0 / 3, tcp.PacketShare, 6);
    }

    // ------------------------------------------------------------------ over time

    [Fact]
    public void PacketsAtOneInstantAreOneBar()
    {
        // the samples all carry the same moment: there is no span, so there is no rate to tell either
        var stats = PacketStats.Build(Samples);
        Assert.Equal(0.0, stats.Seconds, 9);
        Assert.Equal(stats.Bytes, Assert.Single(stats.Series));
        Assert.Equal(0.0, stats.BucketSeconds, 9);
        Assert.Equal("—", stats.AverageRateText);
        Assert.Empty(stats.BucketText);
    }

    [Fact]
    public void TheChartSpreadsTheBytesOverTheTimeTheyCover()
    {
        var stats = PacketStats.Build(new[]
        {
            Tcp("10.0.0.1", "10.0.0.2", 1000, 80, number: 1, seconds: 10, wireLength: 100),
            Tcp("10.0.0.1", "10.0.0.2", 1000, 80, Frames.Ack, number: 2, seconds: 11, wireLength: 300),
        });
        Assert.Equal(1.0, stats.Seconds, 9);                       // from the first packet to the last
        Assert.Equal(PacketStats.Buckets, stats.Series.Count);
        Assert.Equal(100, stats.Series[0]);                   // the first packet in the first bar
        Assert.Equal(300, stats.Series[^1]);                  // the last one in the last bar, not past its end
        Assert.Equal(400, stats.Series.Sum());
        Assert.Equal(1.0 / PacketStats.Buckets, stats.BucketSeconds, 9);
        Assert.Equal(3200.0, stats.AverageBitsPerSecond, 6);   // 400 bytes over one second
        Assert.Equal(300.0 * 8 * PacketStats.Buckets, stats.PeakBitsPerSecond, 6);
        Assert.Contains("bar", stats.BucketText);
    }

    [Fact]
    public void PacketsOutOfOrderStillGiveTheRightSpan()
    {
        // a pcap file may hold them in any order
        var stats = PacketStats.Build(new[]
        {
            Tcp("10.0.0.1", "10.0.0.2", 1000, 80, number: 1, seconds: 5),
            Tcp("10.0.0.1", "10.0.0.2", 1000, 80, Frames.Ack, number: 2, seconds: 1),
        });
        Assert.Equal(4.0, stats.Seconds, 9);
        var c = Only(stats);
        Assert.Equal(1.0, c.FirstSeconds, 9);
        Assert.Equal(5.0, c.LastSeconds, 9);
        Assert.Equal(4.0, c.Seconds, 9);
    }

    // ------------------------------------------------------------------ the numbers as text

    [Theory]
    [InlineData(0, "0 B")]
    [InlineData(512, "512 B")]
    [InlineData(1536, "1.5 KB")]
    [InlineData(5 * 1024 * 1024, "5.0 MB")]
    public void SizesReadAsTheRestOfTheAppWritesThem(long bytes, string expected) => Assert.Equal(expected, PacketStats.Size(bytes));

    [Theory]
    [InlineData(0, "0 bps")]
    [InlineData(999, "999 bps")]
    [InlineData(1500, "1.5 kbps")]
    [InlineData(2_500_000, "2.5 Mbps")]
    [InlineData(3_000_000_000, "3.0 Gbps")]
    public void RatesAreInBitsAsANetworkIsTalkedAbout(double bitsPerSecond, string expected)
        => Assert.Equal(expected, PacketStats.Rate(bitsPerSecond));

    [Theory]
    [InlineData(0, "0 s")]
    [InlineData(0.000004, "4 µs")]
    [InlineData(0.0125, "12.5 ms")]
    [InlineData(2.5, "2.50 s")]
    [InlineData(135, "2 min 15 s")]
    public void TimeSpansReadAtAGlance(double seconds, string expected) => Assert.Equal(expected, PacketStats.Span(seconds));
}
