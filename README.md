# Cloudflare Access Updater

A .NET 11 console app for keeping a Cloudflare Zero Trust reusable Access policy in sync with your home network's public IP addresses. It has no third-party NuGet dependencies.

## What it does

- Discovers public IPv4 and IPv6 separately over HTTPS, trying ipify first and falling back to ident.me (no configured HTTP proxy).
- Masks host bits to calculate each configured CIDR (defaults: IPv4 /32, IPv6 /64).
- Updates a single account-level reusable Access policy by account ID and policy UUID.
- Replaces existing IP Include rules with the discovered ranges. Include rules are OR conditions, so either address family can match.
- Replaces existing country Require rules with the configured country (AND condition); leave COUNTRY empty to remove them.
- Preserves other Require rules, all Exclude rules, the name, action, and documented writable settings.
- Skips all Cloudflare requests when the detected ranges and country match the last successful sync. When a GET is needed, matching rules skip the PUT.
- Optionally emails one or more recipients after an IPv4 or IPv6 change persists for a configured number of checks.
- If only one IP family can be detected, uses only that family (removes the old rule for the missing family). If both fail, leaves the policy unchanged and reports an error rather than creating empty or unrestricted rules.
- Refuses to alter Deny or Service Auth policies, non-IP Include rules, or unknown policy fields. Use a dedicated IP policy.
- Runs once or repeats at a configurable fixed delay.

It does not create policies, edit tunnels, or modify other policies. Only reusable account-level policies are supported; older application-scoped policies must be migrated or replaced first.

## 1. Create a Cloudflare API token

In your Cloudflare dashboard create a custom API token with **Account > Access: Policies > Edit** (API permission name: Access: Policies Write), scoped to the specific account. If that permission is unavailable, consult the API reference for the broader alternative. Do not use your Global API Key. The token must allow both reading and updating the reusable policy.

Find your Account ID and the UUID of your existing reusable policy. You can list reusable policies with the API at:

    GET https://api.cloudflare.com/client/v4/accounts/<account-id>/access/policies

Check the policy's action and its assigned applications before updating it. The app preserves Allow or Bypass; it does not switch between them. Bypass does not provide Access identity authentication; prefer Allow plus authentication where appropriate. Other policies on an application may grant independent access.

## 2. Configure

Ubuntu:

    cp .env.example .env
    chmod 600 .env
    nano .env

Windows PowerShell:

    Copy-Item .env.example .env
    notepad .env

Fill in your own values:

    CLOUDFLARE_ACCOUNT_ID=your-account-id
    CLOUDFLARE_POLICY_ID=your-policy-uuid
    CLOUDFLARE_API_TOKEN=your-api-token
    IPV4_PREFIX_LENGTH=32
    IPV6_PREFIX_LENGTH=64
    COUNTRY=CA
    UPDATE_INTERVAL_SECONDS=0

| Variable | Required | Meaning |
| --- | --- | --- |
| CLOUDFLARE_ACCOUNT_ID | Yes | 32-character account ID |
| CLOUDFLARE_POLICY_ID | Yes | Reusable policy UUID |
| CLOUDFLARE_API_TOKEN | Yes | Scoped API token |
| IPV4_PREFIX_LENGTH | No | 1-32, default 32 |
| IPV6_PREFIX_LENGTH | No | 1-128, default 64 |
| COUNTRY | No | Two-letter country code, such as CA; blank removes existing country Require rules |
| UPDATE_INTERVAL_SECONDS | No | 0 or 1-86400; default 0 (one shot). Recommend 300 or longer for repeated runs |

The .env file is loaded from the working directory or a path specified with --env. Existing process environment variables take precedence. The parser accepts simple KEY=value, single/double quoted values, full-line comments and whitespace-prefixed inline comments; no variable expansion or multiline values. Do not commit or share your .env. The Docker build excludes it.

Prefix length 0 is intentionally prohibited. Smaller prefixes grant access to a larger address range. A server's IPv6 /64 may not represent the network of every client in your house if your router assigns different prefixes per VLAN.

### Change detection

The first regular check reads the policy and updates it if needed. Later checks still look up both public addresses. They contact Cloudflare only when the effective ranges or country change, or a previous sync needs retrying. A missing family changes the set of ranges. If both lookups fail, the last successful sync is retained.

The updater stores sync and email history per account and policy in a writable `.updater-state` directory beside the selected .env file. Set `STATE_DIRECTORY` to override it. Scheduled runs must share this directory. The state contains IP addresses and confirmation counts and excludes credentials. Manual Cloudflare edits may go undetected while the local ranges stay the same. Use `--dry-run` to inspect the live policy. To force a fresh sync and reset email history, stop the updater and remove the policy's JSON state file.

### Optional email alerts

Add these settings to .env to enable alerts. Email defaults to disabled.

    EMAIL_ENABLED=true
    EMAIL_STABLE_CHECKS=3
    EMAIL_FROM=updater@example.com
    EMAIL_TO=alice@example.com,bob@example.com
    SMTP_HOST=smtp.example.com
    SMTP_PORT=587
    SMTP_STARTTLS=true
    SMTP_USERNAME=updater@example.com
    SMTP_PASSWORD=your-smtp-password

Use a STARTTLS endpoint (default port 587). Implicit TLS on port 465 is unsupported. For an unauthenticated relay, leave both credentials blank. Set SMTP_STARTTLS=false only for a trusted plaintext relay.

The first detected address in each family establishes a silent baseline. Alerts track full addresses independently, including IPv6 changes within the same /64. The default threshold of 1 sends immediately. With 3 checks at five-minute intervals, an address first seen at 10:00 must also appear at 10:05 and 10:10. A missing reading breaks the streak. A return to the baseline cancels the pending alert. Changes confirmed together share one message with old and new addresses.

The threshold applies only to email. Policy changes run immediately. Email reports observed addresses even if Cloudflare fails. Delivery failures are logged and retried on the next check if the change persists. Dry runs skip email and state changes.

## 3. Test and run from source

Install the .NET 11 SDK and run these commands from the project root (Windows or Ubuntu):

    dotnet run --project src -- --dry-run
    dotnet run --project src
    dotnet run --project tests

Always try --dry-run first: it performs discovery and GET, prints the planned rules, and does not mutate Cloudflare. Then run without --dry-run to apply the changes. Exit code 0 means success (including an unchanged policy); 1 means a one-shot failure. With a positive interval, errors are logged and the next cycle retries. Ctrl+C and Linux SIGTERM stop the application.

## 4. Publish standalone binaries

From the project root, with the .NET 11 SDK and access to NuGet for any required runtime packs:

Windows 11 x64:

    dotnet publish src -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:DebugSymbols=false -o publish/win-x64

Ubuntu x64:

    dotnet publish src -c Release -r linux-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:DebugSymbols=false -o publish/linux-x64

For ARM64, substitute linux-arm64 or win-arm64 as appropriate. The self-contained binary does not need an installed .NET runtime, but Linux still needs supported OS native dependencies. Copy the binary and your .env to the destination machine.

Windows:

    .\publish\win-x64\CloudflareAccessUpdater.exe --dry-run
    .\publish\win-x64\CloudflareAccessUpdater.exe

Ubuntu:

    chmod +x publish/linux-x64/CloudflareAccessUpdater
    ./publish/linux-x64/CloudflareAccessUpdater --dry-run
    ./publish/linux-x64/CloudflareAccessUpdater

For a one-shot deployment, use cron, a systemd timer, or Windows Task Scheduler with the correct working directory or an explicit --env path. Alternatively set UPDATE_INTERVAL_SECONDS=300 and supervise the process.

## 5. Run with Docker on Ubuntu

Build an image (requires a working Docker engine and access to the Microsoft .NET 11 container images):

    docker build -t cloudflare-access-updater:local .

Test without making changes:

    docker run --rm --network host --env-file .env cloudflare-access-updater:local --dry-run

Apply once (override interval):

    docker run --rm --network host --env-file .env -v updater-state:/app/state -e UPDATE_INTERVAL_SECONDS=0 cloudflare-access-updater:local

Run continuously every five minutes with Docker Compose:

    docker compose up --build -d
    docker compose logs -f updater

Compose sets the interval to 300 seconds and restarts the service after a reboot or crash if Docker starts automatically. The container runs as a non-root user with a read-only root filesystem and a writable named volume at `/app/state`. Recreate the container after changing .env:

    docker compose up -d --force-recreate

Stop:

    docker compose down

Host networking is recommended on Ubuntu so IPv6 discovery sees the host's actual IPv6 connectivity. With bridge networks or Docker Desktop on Windows, IPv6 may fail or differ; prefer the native executable on Windows unless your container network is correctly configured. No ports are published or inbound services needed.

Export the image to a tar file if desired:

    docker save -o cloudflare-access-updater.tar cloudflare-access-updater:local

Transfer to another Docker host and run:

    docker load -i cloudflare-access-updater.tar

The .env is runtime configuration, not included in the image.

## Operational cautions

- Test using the host/network whose public addresses should be allowed. VPNs, NAT, CGNAT or different IPv6 networks can make observed addresses differ from client addresses. A CGNAT public address may be shared by other customers. Country matching is based on Cloudflare IP geolocation, which can be inaccurate.
- If one discovery endpoint experiences a temporary outage, that family is removed temporarily. If both fail, stale existing rules remain until a later successful update; this can temporarily allow a reassigned IP and needs monitoring. Logs indicate these cases.
- The app reads, then replaces the documented writable policy fields using PUT. Avoid concurrent manual edits or multiple updater instances against the same policy. There is no transaction with other policy editors.
- Keep a protected administrative recovery path to Cloudflare in case a network or country rule locks you out.
- Access policies only protect traffic going through Cloudflare Access. Ensure your origin is not independently exposed, and review all other applicable policies. An IP restriction alone is not equivalent to individual identity authentication.
- No API token was supplied for development. The included tests exercise mocked requests, not live policy changes.

## References

- Cloudflare reusable policies: https://developers.cloudflare.com/api/zero-trust/access/policies/methods/update/
- Cloudflare policy management and legacy migration: https://developers.cloudflare.com/cloudflare-one/access-controls/policies/policy-management/
- Public IP discovery: https://www.ipify.org/ and https://api.ident.me/
- .NET single-file publishing: https://learn.microsoft.com/dotnet/core/deploying/single-file/
