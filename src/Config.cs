using System.Text.RegularExpressions;

namespace CloudflareAccessUpdater;

public sealed record Config(string AccountId, string PolicyId, string Token, int V4Prefix, int V6Prefix,
    string? Country, int IntervalSeconds)
{
    public string StateDirectory { get; init; } = ".updater-state";
    public EmailSettings? Email { get; init; }

    public static Config Load(string path)
    {
        var file = File.Exists(path) ? ParseEnv(File.ReadAllLines(path)) : new Dictionary<string, string>();
        string? Read(string key) => Environment.GetEnvironmentVariable(key) ?? file.GetValueOrDefault(key);
        string Required(string key) => !string.IsNullOrWhiteSpace(Read(key)) ? Read(key)!.Trim()
            : throw new InvalidOperationException($"Missing {key}.");
        int Number(string key, int fallback, int min, int max)
        {
            var value = Read(key);
            if (string.IsNullOrWhiteSpace(value)) return fallback;
            if (!int.TryParse(value, out var parsed) || parsed < min || parsed > max)
                throw new InvalidOperationException($"{key} must be between {min} and {max}.");
            return parsed;
        }
        bool Flag(string key, bool fallback)
        {
            var value = Read(key);
            if (string.IsNullOrWhiteSpace(value)) return fallback;
            if (bool.TryParse(value, out var flag)) return flag;
            throw new InvalidOperationException($"{key} must be true or false.");
        }

        var account = Required("CLOUDFLARE_ACCOUNT_ID");
        var policy = Required("CLOUDFLARE_POLICY_ID");
        if (!Regex.IsMatch(account, @"\A[0-9a-fA-F]{32}\z")) throw new InvalidOperationException("Invalid account ID (expected 32 hexadecimal characters).");
        if (!Guid.TryParseExact(policy, "D", out var guid)) throw new InvalidOperationException("Invalid policy ID (expected a UUID).");
        var country = Read("COUNTRY")?.Trim().ToUpperInvariant();
        if (string.IsNullOrEmpty(country)) country = null;
        if (country is not null && !Regex.IsMatch(country, @"\A[A-Z]{2}\z"))
            throw new InvalidOperationException("COUNTRY must be a two-letter country code, e.g. CA.");
        return new(account, guid.ToString(), Required("CLOUDFLARE_API_TOKEN"),
            Number("IPV4_PREFIX_LENGTH", 32, 1, 32), Number("IPV6_PREFIX_LENGTH", 64, 1, 128),
            country, Number("UPDATE_INTERVAL_SECONDS", 0, 0, 86400))
        {
            StateDirectory = string.IsNullOrWhiteSpace(Read("STATE_DIRECTORY"))
                ? Path.Combine(Path.GetDirectoryName(Path.GetFullPath(path))!, ".updater-state")
                : Required("STATE_DIRECTORY"),
            Email = Flag("EMAIL_ENABLED", false)
                ? new EmailSettings(Required("SMTP_HOST"), Number("SMTP_PORT", 587, 1, 65535),
                    Flag("SMTP_STARTTLS", true), Read("SMTP_USERNAME")?.Trim(), Read("SMTP_PASSWORD"),
                    Required("EMAIL_FROM"), Required("EMAIL_TO"), Number("EMAIL_STABLE_CHECKS", 1, 1, int.MaxValue))
                : null
        };
    }

    public static Dictionary<string, string> ParseEnv(IEnumerable<string> lines)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        var lineNumber = 0;
        foreach (var raw in lines)
        {
            lineNumber++;
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            if (line.StartsWith("export ", StringComparison.Ordinal)) line = line[7..].TrimStart();
            var split = line.IndexOf('=');
            if (split <= 0) throw new InvalidOperationException($"Invalid .env line {lineNumber}.");
            var key = line[..split].Trim();
            var value = line[(split + 1)..].Trim();
            if (!Regex.IsMatch(key, @"\A[A-Za-z_][A-Za-z0-9_]*\z")) throw new InvalidOperationException($"Invalid .env key on line {lineNumber}.");
            if (value.StartsWith('"') || value.StartsWith('\''))
            {
                var end = value.IndexOf(value[0], 1);
                if (end < 0 || (value[(end + 1)..].Trim() is var tail && tail.Length > 0 && !tail.StartsWith('#')))
                    throw new InvalidOperationException($"Invalid quoted value on .env line {lineNumber}.");
                value = value[1..end];
            }
            else
            {
                var comment = Regex.Match(value, @"\s+#");
                if (comment.Success) value = value[..comment.Index].TrimEnd();
            }
            values[key] = value;
        }
        return values;
    }
}
