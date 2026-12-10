using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace Echoes.Helpers;

// DigitalOcean's part of dynamic DNS: its account fingerprint, its job keys and its check. A job keeps one record: the
// domain's name (lower-case ASCII, as DigitalOceanApi.NormalizeDomain gives it) and the record's number.
public sealed partial class DdnsService
{
    /// <summary>The fingerprint of a DigitalOcean account's token (as <see cref="AccountKeyOf"/>), under its own label
    /// so it can never equal another provider's.</summary>
    public static string DigitalOceanKeyOf(string? token)
    {
        byte[] mac = HMACSHA256.HashData(Encoding.UTF8.GetBytes("Echoes.DDNS.digitalocean.v1"), Encoding.UTF8.GetBytes((token ?? string.Empty).Trim()));
        return Convert.ToHexString(mac, 0, 16).ToLowerInvariant();
    }

    /// <summary>A DigitalOcean domain as a job keeps it: its checked name in lower-case ASCII ("example.com").</summary>
    public static bool IsDigitalOceanZoneKey(string? zoneId) => DigitalOceanApi.IsDomainKey(zoneId);

    /// <summary>A DigitalOcean record id as a job keeps it: the number in plain decimal ("12345", never "012345").</summary>
    public static bool IsDigitalOceanRecordKey(string? recordId)
        => DigitalOceanApi.TryParseId(recordId, out long id) && id.ToString(CultureInfo.InvariantCulture) == recordId;

    // A DigitalOcean record: one GET, and a PATCH of its data only when it isn't the address (its name, TTL and the rest
    // stay as they are).
    private async Task CheckDigitalOceanAsync(Job job, Credentials creds, string zoneId, string recordId, string address, CancellationToken ct)
    {
        if (!IsDigitalOceanZoneKey(zoneId) || !DigitalOceanApi.TryParseId(recordId, out long id))
        {
            Finish(job, DdnsState.Error, "This record can't be kept updated (unknown domain or record). Remove it here.", Backoff.Refused);
            return;
        }
        DigitalOceanApi api;
        try
        {
            api = DigitalOceanApi.Create(creds.Token, creds.Proxy.Length > 0 ? creds.Proxy : null,
                                         creds.Proxy.Length > 0 ? creds.ProxyUser : null, creds.Proxy.Length > 0 ? creds.ProxyPass : null);
        }
        catch (ArgumentException ex)
        {
            Finish(job, DdnsState.Error, ex.Message, Backoff.Refused);
            return;
        }
        using (api)
        {
            string path = DigitalOceanApi.RecordPath(zoneId, id);
            var read = await api.GetAsync(path, ct).ConfigureAwait(false);
            if (!read.Success)
            {
                FinishDigitalOceanError(job, read, "read");
                return;
            }
            if (read.Body?["domain_record"] is not JsonObject record)
            {
                Finish(job, DdnsState.Error, "DigitalOcean's answer for the record couldn't be read.", Backoff.Network);
                return;
            }
            string type = CfJson.Str(record["type"]).ToUpperInvariant();
            if (type != job.Type)
            {
                Finish(job, DdnsState.Error, $"The record isn't an {job.Type} record any more ({DigitalOceanApi.Clip(type, 10)}). Remove it here.",
                       Backoff.Refused);
                return;
            }
            string currentRaw = CfJson.Str(record["data"]);
            string? current = DdnsIpDetector.Canonical(currentRaw);
            if (current == address)
            {
                Finish(job, DdnsState.UpToDate, $"Up to date ({address}).", Backoff.None, recordIp: address, verified: true);
                return;
            }

            // removed (or replaced by a restore) while the record was read: no longer ours to change
            lock (_gate)
                if (!_jobs.Contains(job)) return;
            // the type goes along: a DigitalOcean record change names it
            var write = await api.PatchAsync(path, new JsonObject { ["type"] = job.Type, ["data"] = address }, ct).ConfigureAwait(false);
            if (!write.Success)
            {
                FinishDigitalOceanError(job, write, "update");
                return;
            }
            string old = current ?? DigitalOceanApi.Clip(currentRaw, 100);
            Finish(job, DdnsState.Updated, old.Length > 0 ? $"Changed from {old} to {address}." : $"Set to {address}.",
                   Backoff.None, recordIp: address, verified: true, previous: old);
        }
    }

    private void FinishDigitalOceanError(Job job, DoResponse r, string what)
    {
        string zone;
        lock (_gate) zone = job.ZoneName.Length > 0 ? job.ZoneName : "its domain";
        if (r.NotFound)
        {
            Finish(job, DdnsState.Error, $"The record no longer exists in {zone}. Remove it here, or turn it on again for the new record.", Backoff.Refused);
            return;
        }
        if (r.AuthFailed || r.Forbidden)
        {
            Finish(job, DdnsState.Error, $"DigitalOcean refused to {what} the record: {r.Error}", Backoff.Refused);
            return;
        }
        string text = r.Error.StartsWith("Couldn't reach DigitalOcean", StringComparison.Ordinal) || r.Error.StartsWith("DigitalOcean", StringComparison.Ordinal)
            ? r.Error
            : $"Couldn't {what} the record: {r.Error}";
        Finish(job, DdnsState.Error, text, Backoff.Network);
    }
}
