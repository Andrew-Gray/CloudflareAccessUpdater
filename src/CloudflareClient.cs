using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace CloudflareAccessUpdater;

internal sealed class CloudflareClient(HttpClient client, Config config)
{
    private readonly string url =
        $"https://api.cloudflare.com/client/v4/accounts/{config.AccountId}/access/policies/{config.PolicyId}";

    public async Task<JsonObject> GetPolicyAsync(CancellationToken token)
    {
        var current = await RequestAsync(HttpMethod.Get, null, token);
        if (!HasExpectedId(current))
            throw new InvalidOperationException("Returned policy ID does not match the configured ID.");

        return current;
    }

    public async Task UpdatePolicyAsync(JsonObject desired, CancellationToken token)
    {
        var updated = await RequestAsync(HttpMethod.Put, desired, token);
        if (!HasExpectedId(updated) || !Policy.RulesMatch(updated, desired))
            throw new InvalidOperationException("Update response did not confirm the intended rules. Check the policy in Cloudflare.");
    }

    private bool HasExpectedId(JsonObject policy) =>
        Guid.TryParse(policy["id"]?.GetValue<string>(), out var id) && id == Guid.Parse(config.PolicyId);

    private async Task<JsonObject> RequestAsync(HttpMethod method, JsonObject? body, CancellationToken cancellation)
    {
        using var request = new HttpRequestMessage(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", config.Token);
        if (body is not null) request.Content = JsonContent.Create(body);
        using var response = await client.SendAsync(request, cancellation);
        JsonObject? envelope;
        try
        {
            envelope = JsonNode.Parse(await response.Content.ReadAsStringAsync(cancellation)) as JsonObject;
        }
        catch (JsonException)
        {
            throw new InvalidOperationException($"Cloudflare returned invalid JSON (HTTP {(int)response.StatusCode}).");
        }

        if (!response.IsSuccessStatusCode || envelope?["success"]?.GetValue<bool>() != true)
        {
            var codes = envelope?["errors"] is JsonArray errors
                ? string.Join(", ", errors.Select(e => e?["code"]?.ToJsonString())) : "unknown";
            throw new InvalidOperationException($"Cloudflare {method} failed (HTTP {(int)response.StatusCode}, error codes: {codes}).");
        }
        return envelope["result"] as JsonObject ?? throw new InvalidOperationException("Cloudflare returned no policy.");
    }
}
