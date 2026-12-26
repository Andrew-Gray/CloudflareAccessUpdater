namespace CloudflareAccessUpdater;

internal static class ChangeNotifications
{
    public static void Observe(StateStore store, EmailSettings? email, string? ipv4, string? ipv6)
    {
        var state = store.Current;
        var checks = email?.StableChecks ?? 1;
        store.Save(state with
        {
            IPv4 = email == null ? new() : state.IPv4.Observe(ipv4, checks),
            IPv6 = email == null ? new() : state.IPv6.Observe(ipv6, checks)
        });
    }

    public static async Task SendPendingAsync(StateStore store, int required, Func<string, CancellationToken, Task> send,
        Action<string> log, CancellationToken token)
    {
        var state = store.Current;
        var changes = new List<string>();
        AddressHistory Confirm(string family, AddressHistory history)
        {
            if (history.Checks < required || history.Candidate == null) return history;
            changes.Add($"{family}: {history.Baseline} -> {history.Candidate}");
            return new AddressHistory(history.Candidate);
        }

        var confirmed = state with
        {
            IPv4 = Confirm("IPv4", state.IPv4),
            IPv6 = Confirm("IPv6", state.IPv6)
        };
        if (changes.Count == 0) return;

        try
        {
            await send(string.Join(Environment.NewLine, changes), token);
        }
        catch (Exception ex) when (!token.IsCancellationRequested)
        {
            log($"ERROR: IP change email failed ({ex.GetType().Name}). Will retry if the change persists.");
            return;
        }

        store.Save(confirmed);
        log("IP change email sent.");
    }
}
