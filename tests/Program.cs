using CloudflareAccessUpdater;
using System.Net;
using System.Text.Json.Nodes;

const string Id = "1b1ba2d9-14a7-4a14-b937-6754fe31611b";
using var state = new TestDirectory();
var config = new Config(new string('a', 32), Id, "test-token", 32, 64, "CA", 0)
    { StateDirectory = state.Path };
var tests = 0;
void Assert(bool condition, string description)
{
    if (!condition) throw new Exception("FAIL: " + description);
    tests++;
    Console.WriteLine("PASS: " + description);
}
void Throws(Action action, string description)
{
    try { action(); }
    catch (InvalidOperationException) { Assert(true, description); return; }
    throw new Exception("FAIL: " + description);
}
JsonObject Current() => JsonNode.Parse("""
    {"id":"1b1ba2d9-14a7-4a14-b937-6754fe31611b","name":"Home","decision":"allow",
    "uid":"1b1ba2d9-14a7-4a14-b937-6754fe31611b",
    "include":[{"ip":{"ip":"8.8.4.4/32"}}],
    "require":[{"geo":{"country_code":"US"}},{"email":{"email":"example@example.com"}}],
    "exclude":[{"ip":{"ip":"9.9.9.9/32"}}],"session_duration":"24h","reusable":true}
    """)!.AsObject();
Assert(IpRanges.Cidr(IPAddress.Parse("8.8.4.17"), 24) == "8.8.4.0/24", "IPv4 /24");
Assert(IpRanges.Cidr(IPAddress.Parse("8.8.4.17"), 32) == "8.8.4.17/32", "IPv4 /32");
Assert(IpRanges.Cidr(IPAddress.Parse("2600:abcd:1234:5678:ffff::1"), 64) == "2600:abcd:1234:5678::/64", "IPv6 /64");
Assert(IpRanges.Cidr(IPAddress.Parse("2600:abcd:1234:5678:ffff::1"), 61) == "2600:abcd:1234:5678::/61", "non-octet mask /61");
Assert(IpRanges.Cidr(IPAddress.Parse("2600::1"), 128) == "2600::1/128", "IPv6 /128");
Assert(!IpRanges.IsPublic(IPAddress.Parse("192.168.1.1")) && !IpRanges.IsPublic(IPAddress.Parse("100.64.1.1")) &&
    !IpRanges.IsPublic(IPAddress.Parse("fd00::1")) && !IpRanges.IsPublic(IPAddress.Parse("::ffff:8.8.8.8")) &&
    IpRanges.IsPublic(IPAddress.Parse("2600::1")), "reject non-public addresses");
var env = Config.ParseEnv(["# comment", "COUNTRY = 'CA' # optional", "TOKEN=abc#literal", "EMPTY=", "N=64 # prefix"]);
Assert(env["COUNTRY"] == "CA" && env["TOKEN"] == "abc#literal" && env["EMPTY"] == "" && env["N"] == "64", ".env parsing");
Throws(() => Config.ParseEnv(["BAD LINE"]), "reject invalid .env");
var dual = Policy.Build(Current(), ["8.8.8.8/32", "2600::/64"], "CA");
Assert(!dual.ContainsKey("uid"), "accept Cloudflare uid and omit it from policy updates");
Assert(dual["include"]!.AsArray().Count == 2 && dual["require"]!.AsArray().Count == 2 &&
    dual["require"]![1]!["geo"]!["country_code"]!.GetValue<string>() == "CA", "dual-stack with country AND existing requirement");
Assert(dual["exclude"]!.AsArray().Count == 1 && dual["session_duration"]!.GetValue<string>() == "24h" &&
    dual["id"] is null, "preserve unrelated settings and strip read-only fields");
var v4 = Policy.Build(Current(), ["8.8.8.8/32"], null);
Assert(v4["include"]!.AsArray().Count == 1 && v4["require"]!.AsArray().Count == 1 &&
    v4["require"]![0]!["email"] is not null, "IPv4 only and no country");
var v6 = Policy.Build(Current(), ["2600::/64"], "CA");
Assert(v6["include"]!.AsArray().Count == 1, "IPv6 only");
Throws(() => Policy.Build(Current(), [], "CA"), "refuse empty Include");
var unsafePolicy = Current(); unsafePolicy["include"] = JsonNode.Parse("""[{"everyone":{}}]""");
Throws(() => Policy.Build(unsafePolicy, ["8.8.8.8/32"], "CA"), "refuse unrelated Include rules");
var reordered = dual.DeepClone().AsObject();
reordered["include"] = new JsonArray(dual["include"]![1]!.DeepClone(), dual["include"]![0]!.DeepClone());
Assert(Policy.RulesMatch(reordered, dual), "no-op when rule ordering differs");
var unknown = Current(); unknown["future_field"] = true;
Throws(() => Policy.Build(unknown, ["8.8.8.8/32"], null), "refuse unknown policy fields");

foreach (var mode in new[] { "dry", "write", "noop", "fallback", "v4", "offline", "api-error" })
{
    var calls = new List<HttpMethod>();
    using var discovery = new HttpClient(new FakeHandler((r, _) =>
    {
        var host = r.RequestUri!.Host;
        var ipv6 = host is "api6.ipify.org" or "6.ident.me";
        if (mode == "offline" || (mode == "v4" && ipv6) || (mode == "fallback" && host == "api6.ipify.org"))
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        if (mode != "fallback" && host is "4.ident.me" or "6.ident.me")
            throw new Exception("FAIL: fallback requested after a successful lookup");
        var address = mode == "fallback" && host == "api.ipify.org" ? "" : ipv6 ? "2600::1" : "8.8.8.8";
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(address) });
    }));
    using var api = new HttpClient(new FakeHandler(async (r, ct) =>
    {
        calls.Add(r.Method);
        Assert(r.Headers.Authorization?.Parameter == "test-token" && r.RequestUri!.AbsolutePath.EndsWith("/access/policies/" + Id), "API auth and policy path");
        if (mode == "api-error") return new HttpResponseMessage(HttpStatusCode.Forbidden)
            { Content = new StringContent("""{"success":false,"errors":[{"code":10000}]}""") };
        JsonObject result;
        if (r.Method == HttpMethod.Put)
        {
            result = JsonNode.Parse(await r.Content!.ReadAsStringAsync(ct))!.AsObject();
            Assert(result["include"]!.AsArray().Count == (mode == "v4" ? 1 : 2), "PUT carries only detected families");
        }
        else result = mode == "noop" ? dual.DeepClone().AsObject() : Current();
        result["id"] = Id;
        return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(
            new JsonObject { ["success"] = true, ["result"] = result }.ToJsonString()) };
    }));
    try
    {
        var isolated = config with { StateDirectory = Path.Combine(state.Path, mode) };
        await Updater.RunAsync(isolated, discovery, api, mode == "dry", _ => {}, CancellationToken.None);
        Assert(mode is not ("offline" or "api-error"), mode + " succeeds");
        Assert(calls.Count == (mode is "write" or "fallback" or "v4" ? 2 : 1) &&
            (calls.Count != 2 || calls[1] == HttpMethod.Put), mode + " expected API calls");
    }
    catch (InvalidOperationException) when (mode is "offline" or "api-error")
    {
        Assert(calls.Count == (mode == "offline" ? 0 : 1), mode + " aborts without PUT");
    }
}
var monitored = config with
{
    Email = new EmailSettings("localhost", 587, true, null, null, "test@example.com",
        "one@example.com,two@example.com", 2)
};
var ipv4 = "8.8.8.8";
var ipv6 = "2600::1";
var requests = 0;
var failPut = false;
var failMail = false;
var messages = new List<string>();
var remote = dual.DeepClone().AsObject();
using var lookup = new HttpClient(new FakeHandler((request, _) =>
{
    var address = request.RequestUri!.Host == "api.ipify.org" ? ipv4 : ipv6;
    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(address) });
}));
using var cloudflare = new HttpClient(new FakeHandler(async (request, ct) =>
{
    requests++;
    if (request.Method == HttpMethod.Put)
    {
        if (failPut) return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        remote = JsonNode.Parse(await request.Content!.ReadAsStringAsync(ct))!.AsObject();
    }
    remote["id"] = Id;
    var result = new JsonObject { ["success"] = true, ["result"] = remote.DeepClone() };
    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(result.ToJsonString()) };
}));
Task Check(bool dry = false) => Updater.RunAsync(monitored, lookup, cloudflare, dry, _ => {}, CancellationToken.None,
    (body, _) =>
    {
        if (failMail) throw new IOException();
        messages.Add(body);
        return Task.CompletedTask;
    });
await Check();
await Check();
Assert(requests == 1 && messages.Count == 0, "first matching GET establishes baseline, next check skips Cloudflare");
ipv4 = "1.1.1.1";
await Check();
Assert(requests == 3 && messages.Count == 0, "policy updates immediately while email waits");
ipv4 = "8.8.8.8";
await Check();
await Check();
Assert(requests == 5 && messages.Count == 0, "reverted change stays silent");
ipv6 = "2600::2";
await Check(true);
await Check();
Assert(requests == 6 && messages.Count == 0, "dry run reads policy without advancing confirmation");
await Check();
await Check();
Assert(requests == 6 && messages.Count == 1 && messages[0].Contains("2600::1 -> 2600::2"),
    "stable IPv6 host change sends one email without a policy call");
ipv4 = "1.1.1.1";
ipv6 = "2601::1";
failPut = true;
try { await Check(); throw new Exception("Expected failed PUT"); }
catch (InvalidOperationException) { }
failPut = false;
failMail = true;
await Check();
Assert(requests == 10 && messages.Count == 1, "failed PUT retries on next check");
failMail = false;
await Check();
Assert(requests == 10 && messages.Count == 2 && messages[1].Contains("1.1.1.1") && messages[1].Contains("2601::1"),
    "failed email retries both changes together without a Cloudflare call");
ipv6 = "2601::2";
await Check();
ipv4 = "8.8.4.4";
await Check();
Assert(messages.Count == 3 && messages[2].Contains("2601::2") && !messages[2].Contains("IPv4"),
    "IPv6 confirms while IPv4 is pending");
ipv6 = "2601::1";
await Check();
Assert(messages.Count == 4 && messages[3].Contains("8.8.4.4") && !messages[3].Contains("IPv6"),
    "IPv4 confirms independently");
monitored = monitored with
{
    Email = new EmailSettings("localhost", 587, true, null, null, "test@example.com", "one@example.com", 1)
};
ipv6 = "2601::3";
await Check();
Assert(messages.Count == 5 && messages[4].Contains("2601::2 -> 2601::3"), "one check sends immediately");
monitored = monitored with { Email = null };
ipv6 = "2601::4";
await Check();
Assert(messages.Count == 5 && requests == 12, "disabled email and unchanged ranges skip both services");
Console.WriteLine($"{tests} assertions passed.");

sealed class TestDirectory : IDisposable
{
    private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("updater-tests-");
    public string Path => directory.FullName;
    public void Dispose() => directory.Delete(recursive: true);
}
sealed class FakeHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> respond) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        => respond(request, cancellationToken);
}
