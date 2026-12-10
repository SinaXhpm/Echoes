using System.Net;
using System.Net.Sockets;
using System.Text;
using Echoes.Helpers;
using Echoes.Tests.Support;

namespace Echoes.Tests;

/// <summary>Service detection and a printer's raw print ports (9100-9107): the printer prints whatever arrives there,
/// so the probe sends nothing to them. Another port gets the HTTP request on the same kind of socket.</summary>
[Collection(Live.Collection)]
public class PrintPortTests
{
    // A loopback listener, a socket connected to it (the scan's socket) and the end it accepted.
    private static async Task<(TcpListener Listener, Socket Client, Socket Server)> OpenAsync(CancellationToken ct)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await client.ConnectAsync(listener.LocalEndpoint, ct);
        var server = await listener.AcceptSocketAsync(ct);
        return (listener, client, server);
    }

    // What the accepted end got within the wait ("" when nothing came).
    private static async Task<string> ReceivedAsync(Socket server, int waitMs)
    {
        var buf = new byte[4096];
        using var cts = new CancellationTokenSource(waitMs);
        try
        {
            int n = await server.ReceiveAsync(buf, SocketFlags.None, cts.Token);
            return Encoding.ASCII.GetString(buf, 0, n);
        }
        catch (OperationCanceledException) { return ""; }
    }

    [Theory]
    [InlineData(9100)]
    [InlineData(9103)]
    [InlineData(9107)]
    public async Task PrintPort_IsSentNothing(int port)
    {
        var ct = TestContext.Current.CancellationToken;
        var (listener, client, server) = await OpenAsync(ct);
        try
        {
            var info = await ServiceScanner.ProbeAsync(IPAddress.Loopback, port, client, "", 1500, ct);
            Assert.Equal("", await ReceivedAsync(server, 2000));
            Assert.Equal(NmapData.ServiceName(port), info.Service);
            Assert.Equal("", info.Banner);
        }
        finally
        {
            client.Dispose(); server.Dispose(); listener.Stop();
        }
    }

    [Fact]
    public void PrintPorts_AreJustTheJetDirectRange()
    {
        Assert.True(ServiceScanner.IsPrintPort(9100));
        Assert.True(ServiceScanner.IsPrintPort(9107));
        Assert.False(ServiceScanner.IsPrintPort(9099));
        Assert.False(ServiceScanner.IsPrintPort(9108));
        Assert.Equal("jetdirect", NmapData.ServiceName(9100));
    }

    [Fact]
    public async Task OtherPort_GetsTheHttpRequest()
    {
        var ct = TestContext.Current.CancellationToken;
        var (listener, client, server) = await OpenAsync(ct);
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var probe = ServiceScanner.ProbeAsync(IPAddress.Loopback, port, client, "", 1500, ct);
            Assert.StartsWith("GET / HTTP/1.0", await ReceivedAsync(server, 8000));
            listener.Stop();   // the probe's next connections are refused at once
            server.Dispose();
            await probe;
        }
        finally
        {
            client.Dispose(); server.Dispose(); listener.Stop();
        }
    }
}
