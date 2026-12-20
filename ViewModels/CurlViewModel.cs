using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Echoes.Helpers;

namespace Echoes.ViewModels;

/// <summary>A selectable outgoing network interface. Ip == null means "Auto" (let the OS route).</summary>
public sealed record NicOption(string Display, string? Ip)
{
    public override string ToString() => Display;
}

/// <summary>
/// The cURL tab: a request builder (params, headers, body, auth, cookies, options), curl-command import, two engines
/// (system curl / .NET), a response inspector (pretty body, headers, timing, logs, TLS, preview), code snippets, saved
/// requests and a history. The partial files hold each part; this one holds the shell — sections, persistence, the
/// network interfaces and running a request.
/// </summary>
public partial class CurlViewModel : ObservableObject
{
    private readonly ToolStore Store = ToolStore.Current;   // this instance's settings: its own copy when it is one of several tabs (ToolStore)

    // The page is two panes side by side — the request on the left, its response on the right (CurlView lays them out and
    // sets IsSplit from its own width). Too narrow for two (a phone, a slim window): one pane at a time, and SectionIndex
    // says which — 0 request · 1 response. Both are shown while split, so SectionIndex then only decides what a phone-sized
    // window would come back to.
    [ObservableProperty] private int _sectionIndex;
    [ObservableProperty] private bool _isSplit = true;
    /// <summary>Request tab: 0 Params · 1 Headers · 2 Body · 3 Auth · 4 Cookies · 5 Options · 6 Code.</summary>
    [ObservableProperty] private int _requestTabIndex;
    /// <summary>Response tab: 0 Body · 1 Headers · 2 Timing · 3 Logs · 4 TLS · 5 Preview.</summary>
    [ObservableProperty] private int _responseTabIndex;

    /// <summary>Is the request pane on screen? (Split: always. Otherwise only while it is the chosen pane.)</summary>
    public bool RequestShown => IsSplit || SectionIndex == 0;
    /// <summary>Is the response pane on screen?</summary>
    public bool ResponseShown => IsSplit || SectionIndex == 1;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsIdle))]
    private bool _isWorking;
    public bool IsIdle => !IsWorking;

    /// <summary>Generation of the current run: a stopped run whose last continuation lands after the next one started
    /// can't publish its result or flip the new one back to idle.</summary>
    private int _runGen;
    private CancellationTokenSource? _runCts;
    private int _sslGen;

    /// <summary>Phones have no curl binary to shell out to: the engine switch is hidden and .NET is used.</summary>
    public bool CanChooseEngine => !OperatingSystem.IsAndroid() && !AppPlatform.IsMobile;

    /// <summary>Android sends through its default network whatever the source address: a request bound to the mobile-data
    /// address while Wi-Fi is up only timed out. There the picker is hidden and the OS routes (Auto).</summary>
    public bool CanChooseInterface => !OperatingSystem.IsAndroid();

    /// <summary>The empty Saved list's hint: a phone has no Ctrl+S (Save current… is right above it).</summary>
    public string SaveHint => AppPlatform.IsMobile ? "A saved request keeps its headers, body and auth."
        : "Ctrl+S keeps the request with its headers, body and auth.";

    public CurlViewModel()
    {
        Params = new CurlKvList(OnParamsChanged);
        Headers = new CurlKvList(OnHeadersChanged);
        Cookies = new CurlKvList(OnCookiesChanged);
        FormFields = new CurlKvList(OnBodyChanged);
        Parts = new CurlPartList(OnBodyChanged);

        RestoreSettings();
        ShowSavedInterface();
        _loaded = true;
        SyncParamsFromUrl();
        RefreshChips();
        RefreshAutoHeaders();
        RegenerateSnippet();
        LoadLibrary();
        _listedAtConstruction = Environment.TickCount64;
        ListInterfacesLater();

        // No handler on the app's Exit for a debounced edit: MainViewModel.FlushPersistence writes it on exit, for this tab
        // and every further one it tracks. An Exit handler here kept every cURL tab ever opened (its page and its last
        // response, body and preview included) alive until the app quit, closed ones too.
    }

    // ================================================================== network interfaces

    [ObservableProperty] private List<NicOption> _interfaces = new();
    [ObservableProperty] private NicOption? _selectedInterface;
    private string? SelectedNicIp => CanChooseInterface ? SelectedInterface?.Ip : null;   // (an imported --interface too)

    // The adapter the user picked (curl.nicIp). Kept while it is down: a VPN that was off when the tab opened fell back to
    // Auto, and that fallback was saved over the choice for good. It is selected again once it comes back; only the user's
    // own pick changes it.
    private string? _preferredNicIp;
    private bool _applyingNics;
    private long _listedAtConstruction;
    private bool _nicsListed;   // the adapters have been read (until then the box holds Auto and the saved choice)
    private int _nicListing;    // the latest listing: an older one still on its way is dropped
    // Android: the picker is hidden and the OS routes (CanChooseInterface), so the adapters are only read when an imported
    // command names one (MatchInterface), not at every visit.
    private bool _listForImport;

    partial void OnSelectedInterfaceChanged(NicOption? value)
    {
        if (_loaded && !_applyingNics)
        {
            _preferredNicIp = value?.Ip;
            Store.Profile.SetSetting("curl.nicIp", value?.Ip ?? string.Empty);
        }
        RequestChanged();
    }

    /// <summary>Re-enumerate NICs (the cURL tab became visible) so interfaces that came up / went down show; keeps the
    /// selection while it still exists.</summary>
    public void RefreshInterfaces()
    {
        // A first visit always asks, right after the page's first frame: the constructor started a listing a moment before,
        // so that one refresh is skipped.
        bool justListed = _listedAtConstruction != 0 && Environment.TickCount64 - _listedAtConstruction < 2000;
        _listedAtConstruction = 0;
        if (!justListed) ListInterfacesLater();
    }

    private static readonly NicOption AutoNic = new("Auto (default route)", null);

    // Until the adapters are read: Auto and the adapter last picked, by its address. A request sent meanwhile goes out of it
    // as it would once the list is in (one that is down falls back to Auto then, shown and not saved).
    private void ShowSavedInterface()
    {
        _preferredNicIp = CanChooseInterface ? Store.Profile.GetSetting("curl.nicIp") : null;   // (Android: never a saved adapter)
        var list = new List<NicOption> { AutoNic };
        if (!string.IsNullOrEmpty(_preferredNicIp)) list.Add(new NicOption(_preferredNicIp, _preferredNicIp));
        ShowInterfaces(list);
    }

    // The adapters are read on the thread pool and shown on the UI thread: reading them takes 10-20 ms with many virtual
    // adapters, which held up the first frame of a start that restores a cURL tab (and every visit's refresh after it).
    private void ListInterfacesLater()
    {
        if (!CanChooseInterface && !_listForImport) return;   // Android: nothing to list until an import names an adapter
        int listing = ++_nicListing;
        _ = Task.Run(ReadInterfaces).ContinueWith(t => Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            if (listing != _nicListing) return;   // a newer listing is shown already
            ShowInterfaces(t.Result);
            _nicsListed = true;
        }), CancellationToken.None, TaskContinuationOptions.OnlyOnRanToCompletion, TaskScheduler.Default);
    }

    // Now, on the UI thread: an imported command names an adapter before the listing the page started has come in.
    private void LoadInterfaces()
    {
        ++_nicListing;   // what a listing still on its way would show is older than this
        ShowInterfaces(CanChooseInterface || _listForImport ? ReadInterfaces() : new List<NicOption> { AutoNic });
        _nicsListed = true;
    }

    // Auto, then every address of every adapter that is up (loopback and IPv6 link-local left out). Any thread.
    private static List<NicOption> ReadInterfaces()
    {
        var list = new List<NicOption> { AutoNic };
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    var a = ua.Address;
                    if (a.AddressFamily != AddressFamily.InterNetwork && a.AddressFamily != AddressFamily.InterNetworkV6) continue;
                    if (a.IsIPv6LinkLocal || a.IsIPv6Multicast) continue;   // skip fe80::/link-local noise
                    list.Add(new NicOption($"{ni.Name} — {a}", a.ToString()));
                }
            }
        }
        catch { }
        return list;
    }

    // UI thread: shows a list, with the adapter the user picked selected when it is in it, else Auto.
    private void ShowInterfaces(List<NicOption> list)
    {
        string? keep = _preferredNicIp;
        _applyingNics = true;   // a fallback to Auto (the adapter is down) is shown, not saved
        try
        {
            // the same adapters as last time (every visit refreshes): the list isn't swapped, so the box isn't rebuilt
            if (!list.SequenceEqual(Interfaces)) Interfaces = list;
            SelectedInterface = (!string.IsNullOrEmpty(keep) ? Interfaces.FirstOrDefault(n => n.Ip == keep) : null) ?? Interfaces[0];
        }
        finally { _applyingNics = false; }
    }

    // ================================================================== persistence (debounced)

    private bool _loaded;
    // Headers, body, auth and cookies are deliberately NOT persisted: they carry credentials (Authorization, Cookie, API
    // keys) — a request that should survive a restart is saved explicitly (Saved), which says so. CustomFlags is gone.
    private static readonly HashSet<string> PersistProps = new()
    {
        nameof(Url), nameof(OverrideIp), nameof(Proxy), nameof(ProxyUser), nameof(ProxyPass), nameof(SkipSslVerify),
        nameof(UseDotNetEngine), nameof(HttpMethod), nameof(UseProxy), nameof(WrapBody), nameof(TimeoutSec),
        nameof(FollowRedirects), nameof(Compressed), nameof(HttpVersionIndex), nameof(SnippetLanguage),
    };

    // A stored value that is sealed but doesn't open this run — SecretProtector's key file couldn't be read (a passing
    // condition: SecretProtector caches the miss for the run, the next run may read it) or the profile came from another
    // machine. The field shows its fallback, and the stored value is written back exactly as it was until the user changes
    // THAT field: a save triggered by any other setting (GET → POST, the timeout) used to write the fallback over it — the
    // proxy password became "", a URL with credentials became "https://". UI thread (the snapshot carries them).
    private string? _keepUrl, _keepProxy, _keepProxyPass;

    private void RestoreSettings()
    {
        var ps = Store.Profile;
        // Values that can hold credentials are stored via SecretProtector (see WritePendingPersist). Unprotect passes
        // legacy plaintext straight through (re-saved encrypted on the next change), and a value that can't be decrypted
        // falls back like a missing one — but is kept on disk as stored (see _keepUrl).
        bool migrate = false;
        string Restore(string key, string fallback, out string? unreadable)
        {
            unreadable = null;
            string? raw = ps.GetSetting(key);
            if (raw is null) return fallback;
            string v = SecretProtector.Unprotect(raw);
            if (raw.Length > 0 && v == raw && (key == "curl.proxyPass" || HasUserInfo(raw))) migrate = true;
            if (v.Length > 0 && SecretProtector.IsLegacy(raw)) migrate = true;
            if (v.Length == 0 && raw.Length > 0) { unreadable = raw; return fallback; }   // sealed, and it didn't open here
            return v;
        }
        // _loaded is still false: these sets neither persist nor refresh anything
        Url = Restore("curl.url", Store.History.Last("curl.url") ?? "https://", out _keepUrl);
        OverrideIp = ps.GetSetting("curl.overrideIp") ?? string.Empty;
        Proxy = Restore("curl.proxy", Store.History.Last("curl.proxy") ?? string.Empty, out _keepProxy);
        ProxyUser = ps.GetSetting("curl.proxyUser") ?? string.Empty;
        ProxyPass = Restore("curl.proxyPass", string.Empty, out _keepProxyPass);
        ps.Remove("curl.flags");   // purge the plaintext header/credential copy earlier builds wrote (no-op once gone)
        SkipSslVerify = ps.GetBool("curl.skipSsl");
        // Android has no curl binary: the managed engine there (a value the user saved still wins on desktop)
        UseDotNetEngine = !CanChooseEngine || ps.GetBool("curl.useDotNet", false);
        HttpMethod = ps.GetSetting("curl.method") is { Length: > 0 } m ? m : "GET";
        UseProxy = ps.GetBool("curl.useProxy");
        WrapBody = ps.GetBool("curl.wrapRawBody");
        TimeoutSec = Math.Clamp(ps.GetInt("curl.timeout", 30), 0, 3600);
        FollowRedirects = ps.GetBool("curl.follow", true);
        Compressed = ps.GetBool("curl.compressed", true);
        HttpVersionIndex = Math.Clamp(ps.GetInt("curl.http", 0), 0, 3);
        SnippetLanguage = ps.GetSetting("curl.snippetLang") is { Length: > 0 } sl && RequestSnippets.Languages.Contains(sl) ? sl : "curl";
        RequestTabIndex = Math.Clamp(ps.GetInt("curl.reqTab", 0), 0, CodeTab);
        LibraryIndex = Math.Clamp(ps.GetInt("curl.library", 0), 0, 1);
        IsLibraryOpen = ps.GetBool("curl.libraryOpen");
        SplitPercent = Math.Clamp(ps.GetInt("curl.split", 50), 20, 80);
        if (migrate) SchedulePersist();
    }

    // Keep*: the stored value to write back as is (see _keepUrl), or null to save the field's own value.
    private sealed record PersistSnapshot(string Url, string OverrideIp, string Proxy, string ProxyUser, string ProxyPass,
        bool SkipSsl, bool UseDotNet, string Method, bool UseProxy, bool Wrap, int Timeout, bool Follow, bool Compressed,
        int Http, string SnippetLang, string? KeepUrl, string? KeepProxy, string? KeepProxyPass);

    private PersistSnapshot? _pendingPersist;              // newest unsaved state (swapped atomically)
    private readonly object _persistWriteGate = new();     // serializes writers so an older snapshot can't land last
    private CancellationTokenSource? _persistCts;

    protected override void OnPropertyChanged(System.ComponentModel.PropertyChangedEventArgs e)
    {
        base.OnPropertyChanged(e);
        if (!_loaded || e.PropertyName is not { } n) return;
        // Changed after loading (typed, imported, a saved request opened): the field's own value is saved from now on.
        if (n == nameof(Url)) _keepUrl = null;
        else if (n == nameof(Proxy)) _keepProxy = null;
        else if (n == nameof(ProxyPass)) _keepProxyPass = null;
        if (PersistProps.Contains(n)) SchedulePersist();
        // The request's sub-tab, the Saved / History switch, the sidebar and where the panes are split come back too
        // (saved at once: one value, no typing).
        else if (n == nameof(RequestTabIndex) && RequestTabIndex >= 0) SaveIndex("curl.reqTab", RequestTabIndex);
        else if (n == nameof(LibraryIndex) && LibraryIndex >= 0) SaveIndex("curl.library", LibraryIndex);
        else if (n == nameof(SplitPercent)) SaveIndex("curl.split", SplitPercent);
        else if (n == nameof(IsLibraryOpen)) Store.Profile.SetBool("curl.libraryOpen", IsLibraryOpen);
    }

    private void SaveIndex(string key, int value)
        => Store.Profile.SetSetting(key, value.ToString(System.Globalization.CultureInfo.InvariantCulture));

    // Typing into Url / Proxy / … raises PropertyChanged per keystroke: debounce, so the whole profile isn't re-serialized
    // and atomically rewritten on the UI thread for every character.
    private void SchedulePersist()
    {
        Interlocked.Exchange(ref _pendingPersist, new PersistSnapshot(Url, OverrideIp, Proxy, ProxyUser, ProxyPass,
            SkipSslVerify, UseDotNetEngine, HttpMethod, UseProxy, WrapBody, TimeoutSec, FollowRedirects, Compressed,
            HttpVersionIndex, SnippetLanguage, _keepUrl, _keepProxy, _keepProxyPass));
        _persistCts?.Cancel();
        _persistCts?.Dispose();
        var cts = _persistCts = new CancellationTokenSource();
        _ = Task.Delay(600, cts.Token).ContinueWith(t =>
        {
            if (!t.IsCanceled) WritePendingPersist();
        }, TaskScheduler.Default);
    }

    /// <summary>Write any debounced cURL settings now (app exit / Android pause).</summary>
    public void FlushPendingSave()
    {
        try { _persistCts?.Cancel(); } catch (ObjectDisposedException) { }
        WritePendingPersist();
        FlushLibrary();
    }

    private void WritePendingPersist()
    {
        lock (_persistWriteGate)
        {
            var s = Interlocked.Exchange(ref _pendingPersist, null);
            if (s is null) return;
            try
            {
                // The proxy password is always encrypted at rest; the URL / proxy only when they embed credentials
                // (user:pass@, a ?token= style query value, a Telegram bot token in the path).
                // SecretProtector is machine+user-bound obfuscation, not protection against same-user malware.
                // A stored value that couldn't be opened goes back unchanged (Keep*), never its stand-in.
                Store.Profile.SetMany(
                    ("curl.url", s.KeepUrl ?? (HasUserInfo(s.Url) || UrlSecrets.HasSecrets(s.Url) ? SecretProtector.Protect(s.Url) : s.Url)),
                    ("curl.overrideIp", s.OverrideIp),
                    ("curl.proxy", s.KeepProxy ?? (HasUserInfo(s.Proxy) ? SecretProtector.Protect(s.Proxy) : s.Proxy)),
                    ("curl.proxyUser", s.ProxyUser), ("curl.proxyPass", s.KeepProxyPass ?? SecretProtector.Protect(s.ProxyPass)),
                    ("curl.skipSsl", s.SkipSsl ? "true" : "false"), ("curl.useDotNet", s.UseDotNet ? "true" : "false"),
                    ("curl.method", s.Method), ("curl.useProxy", s.UseProxy ? "true" : "false"),
                    ("curl.wrapRawBody", s.Wrap ? "true" : "false"),
                    ("curl.timeout", s.Timeout.ToString(System.Globalization.CultureInfo.InvariantCulture)),
                    ("curl.follow", s.Follow ? "true" : "false"), ("curl.compressed", s.Compressed ? "true" : "false"),
                    ("curl.http", s.Http.ToString(System.Globalization.CultureInfo.InvariantCulture)),
                    ("curl.snippetLang", s.SnippetLang));
            }
            catch { /* best effort, like every other settings write — never crash a background continuation */ }
        }
    }

    // "scheme://user:pass@host…" or a scheme-less "user:pass@host:port" (accepted for proxies). '?' and '#' are excluded so
    // an '@' in a query ("https://h?mail=a@b") isn't mistaken for credentials.
    private static readonly System.Text.RegularExpressions.Regex UserInfoRx = new(
        @"^((?:[a-z][a-z0-9+.\-]*://)?)[^/?#@\s]+@",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    internal static bool HasUserInfo(string? v) => !string.IsNullOrEmpty(v) && UserInfoRx.IsMatch(v.Trim());
    internal static string StripUserInfo(string v) => UserInfoRx.Replace(v.Trim(), "$1");

    // ================================================================== running a request

    [RelayCommand(AllowConcurrentExecutions = true)]
    private async Task ToggleCurl()
    {
        if (IsWorking) { StopCurl(); return; }
        // a curl command typed (or pasted on one line) into the URL box is imported, not sent
        if (CurlCommand.LooksLikeCurl(Url)) { ImportCurl(Url, fromUrlBox: true); return; }
        try { await SendAsync(); }
        catch (Exception ex)
        {
            // Last line of defence: anything escaping here would be rethrown by the generated command's async void onto
            // the dispatcher and take the whole app down.
            CrashLog.Write("Curl.Send", ex);
            IsWorking = false;
            StopRequestTimer();
            ShowFailure("Request failed", ex.Message, null);
        }
    }

    private async Task SendAsync()
    {
        string url = Url.Trim();
        if (url.Length == 0 || url == "https://" || url == "http://")
        {
            ShowFailure("No URL", "Type a URL, or paste a whole curl command into the URL box.", null);
            SectionIndex = 1;
            return;
        }
        string normalized = CurlRequest.NormalizeUrl(url);
        if (normalized != Url) Url = normalized;   // "example.com" → "http://example.com", as curl reads it

        var req = BuildModel();
        int gen = ++_runGen;
        _runCts?.Cancel();
        var cts = _runCts = new CancellationTokenSource();
        IsWorking = true;
        StartRequestTimer();
        BeginResponse();

        Store.History.Add("curl.url", req.Url);
        if (UseProxy && !string.IsNullOrWhiteSpace(Proxy)) Store.History.Add("curl.proxy", StripUserInfo(Proxy));

        string? nic = SelectedNicIp;
        SslLog = string.Empty;
        _tlsPending = (req, nic, ++_sslGen);
        StartTlsProbeIfShown();

        var opt = new CurlRunOptions { PreferDotNet = UseDotNetEngine || !CanChooseEngine, NicIp = nic, OpenFile = OpenPickedFile };
        CurlResult res;
        try
        {
            // the whole run on the thread pool (opening a picked file may block on the storage provider)
            res = await Task.Run(() => CurlEngine.RunAsync(req, opt, cts.Token));
        }
        catch (Exception ex)
        {
            res = new CurlResult { ErrorTitle = "Request failed", ErrorDetail = ex.Message };
        }
        if (gen != _runGen) return;   // stopped, or a newer run started
        IsWorking = false;
        StopRequestTimer(res.Timing.TotalMs > 0 ? res.Timing.TotalMs : null);
        await ShowResultAsync(res, req, gen);
        AddRecent(req, res);
    }

    [RelayCommand]
    private void StopCurl()
    {
        if (!IsWorking) return;
        IsWorking = false;
        _runGen++;    // the stopped run may no longer publish anything
        _sslGen++;    // nor its TLS probe
        try { _runCts?.Cancel(); } catch { }
        StopRequestTimer();
        ShowStopped();
    }

    // The TLS tab's report is a second connection and handshake to the host: made when the tab is opened for this response,
    // not on every send (a phone woke its radio twice per request for a tab rarely looked at).
    private (CurlRequest Req, string? Nic, int Gen)? _tlsPending;
    private const int TlsTab = 4;

    partial void OnSectionIndexChanged(int value)
    {
        OnPropertyChanged(nameof(RequestShown));
        OnPropertyChanged(nameof(ResponseShown));
        StartTlsProbeIfShown();
    }

    partial void OnIsSplitChanged(bool value)
    {
        OnPropertyChanged(nameof(RequestShown));
        OnPropertyChanged(nameof(ResponseShown));
        StartTlsProbeIfShown();
    }

    partial void OnResponseTabIndexChanged(int value) => StartTlsProbeIfShown();

    // The snippet is rebuilt when its tab comes up, not while it's away (see ScheduleSnippet).
    partial void OnRequestTabIndexChanged(int value)
    {
        if (value == CodeTab && _snippetDirty) RegenerateSnippet();
    }

    private void StartTlsProbeIfShown()
    {
        if (_tlsPending is not { } p || !ResponseShown || ResponseTabIndex != TlsTab) return;
        _tlsPending = null;
        if (p.Gen == _sslGen) _ = RunTlsProbe(p.Req, p.Nic, p.Gen);
    }

    private async Task RunTlsProbe(CurlRequest req, string? nic, int gen)
    {
        try
        {
            string report = await Task.Run(() => CurlTlsProbe.InspectAsync(req, nic, CancellationToken.None));
            if (gen == _sslGen) SslLog = report;
        }
        catch (Exception ex) { if (gen == _sslGen) SslLog = "  TLS Diagnostic Error: " + ex.Message; }
    }

    // Files picked through the storage provider (Android's content:// URIs have no path): opened by the engine when it sends.
    private readonly Dictionary<string, Avalonia.Platform.Storage.IStorageFile> _pickedFiles = new(StringComparer.Ordinal);

    internal void RegisterPickedFile(string key, Avalonia.Platform.Storage.IStorageFile file)
    {
        lock (_pickedFiles) _pickedFiles[key] = file;
    }

    private Stream OpenPickedFile(string path)
    {
        Avalonia.Platform.Storage.IStorageFile? file;
        lock (_pickedFiles) _pickedFiles.TryGetValue(path, out file);
        if (file != null) return file.OpenReadAsync().GetAwaiter().GetResult();   // called on the thread pool
        // Picked in an earlier run (or named by a saved request): an Android content URI opens only through the picker's
        // grant of that run, and iOS lets Echoes read a file outside its own folder only through it too.
        if (path.StartsWith("content:", StringComparison.OrdinalIgnoreCase)) throw new UnauthorizedAccessException(PickAgain);
        try { return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024, useAsync: true); }
        catch (UnauthorizedAccessException) when (OperatingSystem.IsIOS()) { throw new UnauthorizedAccessException(PickAgain); }
    }

    private static string PickAgain =>
        $"Pick the file again: {(OperatingSystem.IsIOS() ? "iOS" : "Android")} doesn't keep access to it after Echoes restarts.";

    // ================================================================== request timer (live while in flight)

    [ObservableProperty] private string _requestTimeText = "—";
    [ObservableProperty] private string _responseSizeText = "—";
    private readonly Stopwatch _reqSw = new();
    private Avalonia.Threading.DispatcherTimer? _reqTimer;

    private void StartRequestTimer()
    {
        ResponseSizeText = "—";
        RequestTimeText = "0 ms";
        _reqSw.Restart();
        _reqTimer ??= CreateReqTimer();
        _reqTimer.Interval = FastTick;
        _reqTimer.Start();
    }

    // Smooth while a request is young; a long wait (a stream, "no timeout", a server that never answers) needn't wake the
    // UI 15 times a second for as long as it lasts, in the background on a phone too.
    private static readonly TimeSpan FastTick = TimeSpan.FromMilliseconds(66), SlowTick = TimeSpan.FromMilliseconds(500);

    private Avalonia.Threading.DispatcherTimer CreateReqTimer()
    {
        var t = new Avalonia.Threading.DispatcherTimer { Interval = FastTick };
        t.Tick += (_, _) =>
        {
            double ms = _reqSw.Elapsed.TotalMilliseconds;
            RequestTimeText = FormatMs(ms);
            if (ms > 2000 && t.Interval != SlowTick) t.Interval = SlowTick;
        };
        return t;
    }

    private void StopRequestTimer(double? engineMs = null)
    {
        _reqTimer?.Stop();
        _reqSw.Stop();
        RequestTimeText = FormatMs(engineMs ?? _reqSw.Elapsed.TotalMilliseconds);
    }

    internal static string FormatMs(double ms) => ms < 1 ? $"{ms:0.##} ms" : ms < 1000 ? $"{ms:0} ms" : $"{ms / 1000.0:0.00} s";
}
