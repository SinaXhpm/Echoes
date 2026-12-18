using System;
using System.Linq;

namespace Echoes.ViewModels;

/// <summary>
/// A tool that can be handed something to work on: the host, address, URL or range typed on the launcher goes into the
/// box it belongs in, ready to run. Filling only — nothing is sent, scanned or connected until the user says so, and a
/// tool that is busy keeps what it has (SSH while a session is live).
/// </summary>
public interface IToolTarget
{
    /// <summary>Puts <paramref name="value"/> in the tool's main box (Target.For shaped it for this tool).</summary>
    void TakeTarget(string value);
}

public partial class PingViewModel : IToolTarget
{
    void IToolTarget.TakeTarget(string value) => TargetHost = value;
}

public partial class DoctorViewModel : IToolTarget
{
    void IToolTarget.TakeTarget(string value) => Target = value;
}

public partial class DnsViewModel : IToolTarget
{
    void IToolTarget.TakeTarget(string value) => DomainName = value;
}

public partial class PortScannerViewModel : IToolTarget
{
    void IToolTarget.TakeTarget(string value) => TargetInput = value;
}

public partial class CheckHostViewModel : IToolTarget
{
    void IToolTarget.TakeTarget(string value) => Host = value;
}

public partial class MonitorViewModel : IToolTarget
{
    void IToolTarget.TakeTarget(string value) => NewTarget = value;
}

public partial class CurlViewModel : IToolTarget
{
    void IToolTarget.TakeTarget(string value) => Url = value;
}

public partial class TlsViewModel : IToolTarget
{
    void IToolTarget.TakeTarget(string value) => Target = value;
}

public partial class IpInfoViewModel : IToolTarget
{
    void IToolTarget.TakeTarget(string value) => TargetIp = value;
}

public partial class SshViewModel : IToolTarget
{
    // the connection form, a saved server picked where one has this address (Prefill); never connects
    void IToolTarget.TakeTarget(string value) => Prefill(value);
}

public partial class SocketViewModel : IToolTarget
{
    // this one has a box each for the host and the port
    void IToolTarget.TakeTarget(string value)
    {
        int colon = value.LastIndexOf(':');
        if (colon > 0 && colon < value.Length - 1 && value[(colon + 1)..].All(char.IsAsciiDigit))
        {
            Host = value[..colon];
            Port = value[(colon + 1)..];
        }
        else Host = value;
    }
}
