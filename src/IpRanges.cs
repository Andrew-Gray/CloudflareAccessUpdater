using System.Net;
using System.Net.Sockets;

namespace CloudflareAccessUpdater;

public static class IpRanges
{
    public static string Cidr(IPAddress address, int prefix)
    {
        var bytes = address.GetAddressBytes();
        if (prefix < 1 || prefix > bytes.Length * 8) throw new ArgumentOutOfRangeException(nameof(prefix));
        for (var i = 0; i < bytes.Length; i++)
        {
            var bits = Math.Clamp(prefix - i * 8, 0, 8);
            bytes[i] &= (byte)(0xff << (8 - bits));
        }
        return $"{new IPAddress(bytes)}/{prefix}";
    }

    public static bool IsPublic(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
            return !(b[0] is 0 or 10 or 127 or >= 224 ||
                b[0] == 100 && b[1] is >= 64 and <= 127 ||
                b[0] == 169 && b[1] == 254 ||
                b[0] == 172 && b[1] is >= 16 and <= 31 ||
                b[0] == 192 && (b[1] == 168 || b[1] == 0 && b[2] is 0 or 2) ||
                b[0] == 198 && (b[1] is 18 or 19 || b[1] == 51 && b[2] == 100) ||
                b[0] == 203 && b[1] == 0 && b[2] == 113);
        return ip.AddressFamily == AddressFamily.InterNetworkV6 &&
            ip.ScopeId == 0 && (b[0] & 0xe0) == 0x20 &&
            !(b[0] == 0x20 && b[1] == 1 && b[2] == 0x0d && b[3] == 0xb8) &&
            !(b[0] == 0x3f && b[1] == 0xff);
    }

    public static async Task<string?> DiscoverAsync(HttpClient client, AddressFamily family, int prefix,
        Action<string> log, CancellationToken token)
    {
        var address = await DiscoverAddressAsync(client, family, log, token);
        return address is null ? null : Cidr(address, prefix);
    }

    internal static async Task<IPAddress?> DiscoverAddressAsync(HttpClient client, AddressFamily family,
        Action<string> log, CancellationToken token)
    {
        var ipv4 = family == AddressFamily.InterNetwork;
        var label = ipv4 ? "IPv4" : "IPv6";
        var endpoints = ipv4
            ? new[] { "https://api.ipify.org/", "https://4.ident.me/" }
            : new[] { "https://api6.ipify.org/", "https://6.ident.me/" };
        foreach (var endpoint in endpoints)
        {
            token.ThrowIfCancellationRequested();
            string body;
            try
            {
                body = await client.GetStringAsync(endpoint, token);
            }
            catch (Exception e) when (!token.IsCancellationRequested && e is HttpRequestException or OperationCanceledException)
            {
                log($"{label} lookup at {endpoint} failed ({e.GetType().Name}).");
                continue;
            }

            if (!IPAddress.TryParse(body.Trim(), out var ip) || ip.AddressFamily != family || !IsPublic(ip))
            {
                log($"{label} lookup at {endpoint} did not return a valid public {label} address.");
                continue;
            }

            log($"{label} detected: {ip}");
            return ip;
        }

        token.ThrowIfCancellationRequested();
        log($"{label} unavailable; no rule will be generated for this family.");
        return null;
    }
}
