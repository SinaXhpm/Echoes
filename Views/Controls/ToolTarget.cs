using System;
using System.Globalization;
using System.Linq;
using System.Net;

namespace Echoes.Views.Controls;

/// <summary>What the launcher's box holds: nothing yet, words to find a tool by, or something the tools can work on.</summary>
public enum TargetKind
{
    None,
    Words,
    /// <summary>A name: example.com, or mail.example.com:587.</summary>
    Host,
    /// <summary>An address: 1.1.1.1, 2606:4700::1111, or one with a port.</summary>
    Ip,
    /// <summary>Something with a scheme or a path: https://example.com/status.</summary>
    Url,
    /// <summary>A stretch of addresses: 192.168.1.0/24.</summary>
    Range,
}

/// <summary>
/// What the launcher made of what was typed: its kind, and the pieces the tools ask for (the host on its own, the port
/// where one was given, the whole URL). Read once per keystroke (<see cref="Read"/>), then every tool on the board asks
/// what it would do with it (<see cref="Verb"/>) and, when it is opened, what it is handed (<see cref="For"/>).
/// </summary>
/// <param name="Text">What was typed, trimmed: what a tool that parses addresses itself is handed.</param>
public readonly record struct Target(TargetKind Kind, string Host, int Port, string Url, string Text)
{
    public static readonly Target None = new(TargetKind.None, string.Empty, 0, string.Empty, string.Empty);

    /// <summary>One host the tools can reach (not a range, not a search): most of them want exactly this.</summary>
    public bool IsHost => Kind is TargetKind.Host or TargetKind.Ip or TargetKind.Url;

    /// <summary>Something a tool can be handed at all, a range included.</summary>
    public bool IsAddress => IsHost || Kind == TargetKind.Range;

    /// <summary>The tool this kind of target calls for, where one stands out: Enter opens it, rather than the first tile
    /// on the board that could use it.</summary>
    public string? Suggests => Kind switch
    {
        TargetKind.Host or TargetKind.Ip => "PING",
        TargetKind.Url => "CURL",
        TargetKind.Range => "SCANNER",
        _ => null,
    };

    /// <summary>What to call it under the box ("domain", "IP address" …).</summary>
    public string Named => Kind switch
    {
        TargetKind.Host => "domain",
        TargetKind.Ip => "IP address",
        TargetKind.Url => "URL",
        TargetKind.Range => "range",
        _ => string.Empty,
    };

    /// <summary>
    /// What was typed, as the board reads it. Anything with a space in it is a search (no address has one); a scheme or a
    /// path makes a URL, a slashed address a range, and a name with a dot in it (or localhost) a host. Everything else is
    /// words: a tool's name, or what you want to do.
    /// </summary>
    public static Target Read(string? typed)
    {
        string text = (typed ?? string.Empty).Trim();
        if (text.Length == 0) return None;
        if (text.Any(char.IsWhiteSpace)) return Words(text);

        if (text.Contains("://", StringComparison.Ordinal))
            return Uri.TryCreate(text, UriKind.Absolute, out var uri) && uri.Host.Length > 0
                ? new Target(TargetKind.Url, Bare(uri.Host), uri.IsDefaultPort ? 0 : uri.Port, text, text)
                : Words(text);

        int slash = text.IndexOf('/');
        if (slash > 0)
        {
            // an address and a width is a range; a host and a path is a URL once it has a scheme
            string before = text[..slash], after = text[(slash + 1)..];
            if (IPAddress.TryParse(before, out _) && IsWidth(after)) return new Target(TargetKind.Range, before, 0, string.Empty, text);
            var head = Read(before);
            return head.IsHost
                ? new Target(TargetKind.Url, head.Host, head.Port, "https://" + text, text)
                : Words(text);
        }

        var (host, port) = SplitPort(text);
        if (host.Length == 0 || port is < 0 or > 65535) return Words(text);
        if (IPAddress.TryParse(Bare(host), out _)) return new Target(TargetKind.Ip, Bare(host), port, string.Empty, text);
        return IsName(host) ? new Target(TargetKind.Host, host, port, string.Empty, text) : Words(text);
    }

    /// <summary>
    /// What this tool would do with the target, for the line under its name on the board ("ping it"); null when the tool
    /// has no use for it, and its tile dims. A tool is left out where the target is the wrong kind for it: only the port
    /// scanner takes a whole range, and only cURL makes sense of a path.
    /// </summary>
    public string? Verb(string tag) => tag switch
    {
        "PING" when IsHost => "ping it",
        "DOCTOR" when IsHost => "why it won't open",
        "DNS" when IsHost => "look up records",
        "SCANNER" when IsAddress => "scan its ports",
        "CHECK-HOST" when IsHost => "check worldwide",
        "MONITOR" when IsHost => "watch it",
        "CURL" when IsHost => "send a request",
        "TLS" when IsHost => "check the certificate",
        "IP INFO" when Kind is TargetKind.Ip or TargetKind.Host => "who owns it",
        "SSH" when Kind is TargetKind.Ip or TargetKind.Host => "connect",
        "SOCKET" when IsHost => "open a socket",
        _ => null,
    };

    /// <summary>What the tool is handed: the host alone, the host and its port, a URL, or the text as typed for the tools
    /// that read addresses themselves (the scanner's ranges, the Monitor's list, the TLS inspector).</summary>
    public string For(string tag) => tag switch
    {
        "CURL" => Kind == TargetKind.Url ? Url : "https://" + WithPort,
        "SOCKET" => WithPort,
        "SCANNER" => Kind == TargetKind.Url ? Host : Text,
        "TLS" or "DOCTOR" or "MONITOR" => Kind == TargetKind.Url ? Text : WithPort,
        _ => Host,
    };

    /// <summary>The host as a tool with one box wants it: with the port where one was typed.</summary>
    private string WithPort => Port > 0 ? Host + ":" + Port.ToString(CultureInfo.InvariantCulture) : Host;

    private static Target Words(string text) => new(TargetKind.Words, string.Empty, 0, string.Empty, text);

    // "[2606:4700::1111]" is how a v6 address is written beside a port: the brackets are not part of it
    private static string Bare(string host)
        => host.Length > 1 && host[0] == '[' && host[^1] == ']' ? host[1..^1] : host;

    // host:port, where what follows the last colon is a port (a bare v6 address has colons of its own and no port)
    private static (string Host, int Port) SplitPort(string text)
    {
        int colon = text.LastIndexOf(':');
        if (colon <= 0 || colon == text.Length - 1) return (text, 0);
        string tail = text[(colon + 1)..];
        if (!tail.All(char.IsAsciiDigit)) return (text, 0);
        string head = text[..colon];
        if (head.Contains(':') && !(head[0] == '[' && head[^1] == ']')) return (text, 0);   // a v6 address, not a port
        return int.TryParse(tail, NumberStyles.None, CultureInfo.InvariantCulture, out int port) ? (head, port) : (text, 0);
    }

    // a name with a dot in it and a letters-only last label (example.com, not 1.2.3), or this machine
    private static bool IsName(string host)
    {
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)) return true;
        if (host.Length > 253 || host.StartsWith('.') || host.EndsWith('.')) return false;
        var labels = host.Split('.');
        if (labels.Length < 2 || labels[^1].Length < 2 || !labels[^1].All(char.IsAsciiLetter)) return false;
        return labels.All(label => label.Length is > 0 and <= 63
                                   && !label.StartsWith('-') && !label.EndsWith('-')
                                   && label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-' || c == '_'));
    }

    // the bits after the slash of a range: 0 … 128, and nothing else
    private static bool IsWidth(string text)
        => text.Length is > 0 and <= 3 && text.All(char.IsAsciiDigit)
           && int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int width) && width <= 128;
}
