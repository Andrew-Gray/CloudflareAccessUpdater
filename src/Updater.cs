using System.Net.Sockets;

namespace CloudflareAccessUpdater;

public static class Updater
{
    public static async Task RunAsync(Config config, HttpClient discovery, HttpClient api, bool dryRun,
        Action<string> log, CancellationToken token, Func<string, CancellationToken, Task>? sendEmail = null)
    {
        using var store = dryRun ? null : new StateStore(config);
        var addresses = await Task.WhenAll(
            IpRanges.DiscoverAddressAsync(discovery, AddressFamily.InterNetwork, log, token),
            IpRanges.DiscoverAddressAsync(discovery, AddressFamily.InterNetworkV6, log, token));
        var ipv4 = addresses[0];
        var ipv6 = addresses[1];
        var cidrs = new List<string>();
        if (ipv4 != null) cidrs.Add(IpRanges.Cidr(ipv4, config.V4Prefix));
        if (ipv6 != null) cidrs.Add(IpRanges.Cidr(ipv6, config.V6Prefix));

        if (store != null)
            ChangeNotifications.Observe(store, config.Email, ipv4?.ToString(), ipv6?.ToString());

        if (cidrs.Count == 0)
            throw new InvalidOperationException("Neither public IP was detected. Policy left unchanged; previous IPs may now be stale.");

        try
        {
            await SyncAsync(config, api, cidrs, store, log, token);
        }
        finally
        {
            if (store != null && config.Email != null && !token.IsCancellationRequested)
                await ChangeNotifications.SendPendingAsync(store, config.Email.StableChecks,
                    sendEmail ?? config.Email.SendAsync, log, token);
        }
    }

    private static async Task SyncAsync(Config config, HttpClient api, List<string> cidrs,
        StateStore? store, Action<string> log, CancellationToken token)
    {
        var rules = $"{string.Join(",", cidrs)}|{config.Country}";
        if (store?.Current.SyncedRules == rules)
        {
            log("IP ranges and country unchanged. Skipping Cloudflare.");
            return;
        }

        var cloudflare = new CloudflareClient(api, config);
        var current = await cloudflare.GetPolicyAsync(token);
        var desired = Policy.Build(current, cidrs, config.Country);
        if (Policy.RulesMatch(current, desired))
        {
            log("Policy already matches; no update necessary.");
        }
        else
        {
            log($"Planned Include: {string.Join(" OR ", cidrs)}; Require country: {config.Country ?? "(none)"}.");
            if (store == null)
            {
                log("Dry run: no policy changes sent.");
                return;
            }

            // A failed response can still mean Cloudflare applied the PUT.
            store.Save(store.Current with { SyncedRules = null });
            await cloudflare.UpdatePolicyAsync(desired, token);
            log("Policy updated successfully.");
        }

        store?.Save(store.Current with { SyncedRules = rules });
    }
}
