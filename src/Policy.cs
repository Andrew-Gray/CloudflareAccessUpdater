using System.Text.Json.Nodes;

namespace CloudflareAccessUpdater;

public static class Policy
{
    private static readonly string[] Writable = ["name", "decision", "include", "exclude", "require",
        "session_duration", "approval_groups", "approval_required", "connection_rules", "isolation_required",
        "mfa_config", "purpose_justification_prompt", "purpose_justification_required"];
    private static readonly string[] ReadOnly = ["id", "uid", "created_at", "updated_at", "reusable",
        "account_id", "app_count", "policy_resolution_account_id"];

    public static JsonObject Build(JsonObject current, IEnumerable<string> cidrs, string? country)
    {
        var ranges = cidrs.Distinct().ToArray();
        if (ranges.Length == 0) throw new InvalidOperationException("No public addresses detected; refusing to update the policy.");
        if (current["decision"]?.GetValue<string>() is not ("allow" or "bypass"))
            throw new InvalidOperationException("Target policy must have Allow or Bypass as its existing action.");
        if (string.IsNullOrWhiteSpace(current["name"]?.GetValue<string>()))
            throw new InvalidOperationException("Policy response is missing its name.");
        foreach (var field in current)
            if (!Writable.Contains(field.Key) && !ReadOnly.Contains(field.Key))
                throw new InvalidOperationException("Policy contains an unrecognized field; refusing to overwrite it: " + field.Key);
        var oldInclude = current["include"] as JsonArray ?? throw new InvalidOperationException("Policy response has no Include array.");
        if (oldInclude.Any(rule => rule is not JsonObject obj || obj.Count != 1 || obj["ip"] is not JsonObject))
            throw new InvalidOperationException("Policy has non-IP Include rules. Use a dedicated IP policy; refusing to overwrite them.");
        var require = ReadRules(current, "require");
        var exclude = ReadRules(current, "exclude");
        var newRequire = new JsonArray(require.Where(rule => rule is not JsonObject obj || !obj.ContainsKey("geo"))
            .Select(rule => rule?.DeepClone()).ToArray());
        if (country is not null) newRequire.Add(new JsonObject { ["geo"] = new JsonObject { ["country_code"] = country } });
        var payload = new JsonObject();
        foreach (var key in Writable)
            if (current.TryGetPropertyValue(key, out var value)) payload[key] = value?.DeepClone();
        payload["include"] = new JsonArray(ranges.Select(cidr => (JsonNode)new JsonObject
            { ["ip"] = new JsonObject { ["ip"] = cidr } }).ToArray());
        payload["require"] = newRequire;
        payload["exclude"] = exclude.DeepClone();
        return payload;
    }

    private static JsonArray ReadRules(JsonObject obj, string key) =>
        obj[key] is null ? new JsonArray() :
        obj[key] as JsonArray ?? throw new InvalidOperationException($"Invalid {key} array in policy.");

    public static bool RulesMatch(JsonObject current, JsonObject desired) =>
        SameRules(ReadRules(current, "include"), ReadRules(desired, "include")) &&
        SameRules(ReadRules(current, "require"), ReadRules(desired, "require"));

    private static bool SameRules(JsonArray left, JsonArray right)
    {
        if (left.Count != right.Count) return false;
        var remaining = right.ToList();
        foreach (var rule in left)
        {
            var index = remaining.FindIndex(other => JsonNode.DeepEquals(rule, other));
            if (index < 0) return false;
            remaining.RemoveAt(index);
        }
        return true;
    }
}
