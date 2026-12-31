// Temporary CI check: the same SSH and DNS calls in a normal build and in a trimmed native build must answer alike.
using System.Net; using DnsClient; using Renci.SshNet;
string dir = args[0], user = args[1]; int port = int.Parse(args[2]);
void Say(string n, Func<string> f) { string r; try { r = f(); } catch (Exception e) { r = "EXCEPTION " + e.GetType().Name + ": " + e.Message.Split('\n')[0]; } Console.WriteLine(n + " => " + r); }
PrivateKeyFile Key(string k) => k.EndsWith("_pw") ? new PrivateKeyFile(Path.Combine(dir, k), "secret") : new PrivateKeyFile(Path.Combine(dir, k));
ConnectionInfo Info(string k = "ed25519") => new("127.0.0.1", port, user, new PrivateKeyAuthenticationMethod(user, Key(k))) { Timeout = TimeSpan.FromSeconds(8) };
string Go(ConnectionInfo ci) { using var c = new SshClient(ci); c.Connect(); var o = c.RunCommand("echo hello").Result.Trim(); return $"{o} kex={ci.CurrentKeyExchangeAlgorithm} enc={ci.CurrentClientEncryption} mac={ci.CurrentClientHmacAlgorithm} host={ci.CurrentHostKeyAlgorithm}"; }
foreach (var k in new[] { "ed25519", "rsa", "ecdsa256", "ecdsa384", "ecdsa521", "ed25519_pw", "rsa_pem", "rsa_pem_pw" })
{ Say("key " + k, () => string.Join(",", Key(k).HostKeyAlgorithms.Select(h => h.Name))); Say("login " + k, () => Go(Info(k))); }
void Each<T>(string kind, Func<ConnectionInfo, IOrderedDictionary<string, T>> pick)
{
    foreach (var n in pick(Info()).Keys.ToList())
        Say(kind + " " + n, () => { var ci = Info(); var d = pick(ci); foreach (var o in d.Keys.ToList()) if (o != n) d.Remove(o); return Go(ci); });
}
Each("kex", c => c.KeyExchangeAlgorithms); Each("enc", c => c.Encryptions); Each("mac", c => c.HmacAlgorithms); Each("host", c => c.HostKeyAlgorithms); Each("zip", c => c.CompressionAlgorithms);
Say("sftp roundtrip", () => { using var c = new SftpClient(Info()); c.Connect(); var data = new byte[200_000]; new Random(1).NextBytes(data); c.UploadFile(new MemoryStream(data), "smoke.bin", true); var back = new MemoryStream(); c.DownloadFile("smoke.bin", back); var listed = c.ListDirectory(".").Any(f => f.Name == "smoke.bin"); c.DeleteFile("smoke.bin"); return $"same={back.ToArray().AsSpan().SequenceEqual(data)} listed={listed}"; });
Say("local forward", () => { using var c = new SshClient(Info()); c.Connect(); var f = new ForwardedPortLocal("127.0.0.1", 0u, "127.0.0.1", (uint)port); c.AddForwardedPort(f); f.Start(); using var t = new System.Net.Sockets.TcpClient("127.0.0.1", (int)f.BoundPort); var buf = new byte[7]; t.GetStream().ReadExactly(buf); f.Stop(); return System.Text.Encoding.ASCII.GetString(buf); });
Say("shell", () => { using var c = new SshClient(Info()); c.Connect(); using var s = c.CreateShellStream("xterm", 80, 24, 0, 0, 1024); Thread.Sleep(1500); return "data=" + (s.Read().Length > 0); });
Say("password refused", () => { using var c = new SshClient("127.0.0.1", port, user, "wrong"); c.Connect(); return "connected"; });
var dns = new LookupClient(new LookupClientOptions(IPAddress.Parse("1.1.1.1")) { UseCache = false, Timeout = TimeSpan.FromSeconds(6), Retries = 3 });
foreach (var (n, t) in new[] { ("example.com", QueryType.A), ("example.com", QueryType.AAAA), ("gmail.com", QueryType.MX), ("google.com", QueryType.TXT), ("example.com", QueryType.NS), ("example.com", QueryType.SOA), ("google.com", QueryType.CAA), ("www.github.com", QueryType.CNAME), ("example.com", QueryType.DS), ("example.com", QueryType.DNSKEY), ("_25._tcp.mail.ietf.org", QueryType.TLSA) })
    Say($"dns {t} {n}", () => { var r = dns.Query(n, t); return (r.HasError ? r.ErrorMessage : "ok") + " " + string.Join(",", r.Answers.Select(a => a.GetType().Name).Distinct().Order()); });
Say("dns ptr", () => string.Join(",", dns.QueryReverse(IPAddress.Parse("8.8.8.8")).Answers.PtrRecords().Select(p => p.PtrDomainName.Value)));
Say("dns tcp", () => { var c = new LookupClient(new LookupClientOptions(IPAddress.Parse("1.1.1.1")) { UseTcpOnly = true, UseCache = false }); return "answers=" + (c.Query("example.com", QueryType.A).Answers.Count > 0); });
Say("dns system servers", () => "found=" + (NameServer.ResolveNameServers().Count > 0));
