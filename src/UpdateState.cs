using System.Text.Json;

namespace CloudflareAccessUpdater;

internal sealed record AddressHistory(string? Baseline = null, string? Candidate = null, int Checks = 0)
{
    public AddressHistory Observe(string? address, int required)
    {
        if (address is null || address == Baseline)
            return new AddressHistory(Baseline);
        if (Baseline is null)
            return new AddressHistory(address);
        if (address != Candidate)
            return new AddressHistory(Baseline, address, 1);

        return Checks >= required ? this : this with { Checks = Checks + 1 };
    }
}

internal sealed record UpdateState
{
    public string? SyncedRules { get; init; }
    public AddressHistory IPv4 { get; init; } = new();
    public AddressHistory IPv6 { get; init; } = new();
}

internal sealed class StateStore : IDisposable
{
    private readonly string path;
    private readonly FileStream fileLock;
    public UpdateState Current { get; private set; } = new();

    public StateStore(Config config)
    {
        Directory.CreateDirectory(config.StateDirectory);
        path = Path.Combine(config.StateDirectory, $"{config.AccountId.ToLowerInvariant()}-{config.PolicyId}.json");
        fileLock = File.Open(path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try
        {
            if (File.Exists(path))
                Current = JsonSerializer.Deserialize<UpdateState>(File.ReadAllText(path)) ?? new();
        }
        catch
        {
            fileLock.Dispose();
            throw;
        }
    }

    public void Save(UpdateState state)
    {
        if (state == Current) return;

        var temporary = path + ".tmp";
        File.WriteAllText(temporary, JsonSerializer.Serialize(state));
        File.Move(temporary, path, overwrite: true);
        Current = state;
    }

    public void Dispose() => fileLock.Dispose();
}
