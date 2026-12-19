# traefik-plugin-abuseipdb

A [Traefik](https://traefik.io) middleware plugin that blocks abusive clients using
[AbuseIPDB](https://www.abuseipdb.com/). It runs entirely inside Traefik through
[Yaegi](https://github.com/traefik/yaegi), so there is no sidecar to deploy.

Two modes are available:

- **`direct`** — calls `GET https://api.abuseipdb.com/api/v2/check` for each client IP.
  Results are cached with a TTL, concurrent lookups for the same IP are coalesced, and the
  local daily quota is enforced against AbuseIPDB's rate-limit headers.
- **`blacklist`** — reads a newline-separated plaintext blacklist file
  (`GET https://api.abuseipdb.com/api/v2/blacklist` with `Accept: text/plain`) and hot-reloads
  it when the file changes. No per-client API calls, so it is not affected by check rate limits.

## Requirements

- Traefik 3.x with plugins enabled (Yaegi-based middleware plugins are experimental).
- An AbuseIPDB API key for direct mode, or a downloaded blacklist file for blacklist mode.
- The plugin is built and tested against Go 1.23 and Yaegi v0.16.3.

## How it works

For every request the middleware:

1. Resolves the client IP from `RemoteAddr` (or from a configured header when the peer is a
   trusted proxy).
2. Skips the lookup for private, loopback, link-local, and other reserved addresses, and for
   addresses in `allowList`.
3. Checks the configured source:
   - direct mode: fresh cache entry, otherwise the AbuseIPDB API;
   - blacklist mode: the in-memory set built from the file.
4. Returns `blockStatusCode` (403 by default) when the address matches, otherwise calls the
   next handler.

Failures follow `failurePolicy`: `open` (default) allows the request, `closed` blocks it.
Direct mode reuses expired cached entries (stale-while-error) before applying the policy.

```mermaid
flowchart TD
    A[Request] --> B[Resolve client IP]
    B --> C{Private, reserved,<br/>or allowList?}
    C -- yes --> N[Next handler]
    C -- no --> D{Mode}
    D -- direct --> E{Fresh cache entry?}
    E -- yes --> F{Score >= threshold?}
    E -- no --> G{Quota available<br/>and no cooldown?}
    G -- yes --> H[GET /check]
    H --> I[Store score with TTL]
    I --> F
    G -- no --> J{Expired entry?}
    J -- yes --> F
    J -- no --> K[failurePolicy]
    D -- blacklist --> L{In blacklist file?}
    L -- yes --> X[Block]
    L -- no --> N
    F -- yes --> X
    F -- no --> N
    K -- open --> N
    K -- closed --> X
    X --> Z[Write blockStatusCode and blockMessage]
```

## Installation

### Plugin catalog

The repository is structured for the [Traefik Plugin Catalog](https://plugins.traefik.io/plugins):
`.traefik.yml` is present and `go.mod` declares the module path. To publish a release, tag the
repository (`v0.1.0`, …) and set the `traefik-plugin` topic on GitHub. The catalog polls GitHub
once a day.

### Static configuration

```yaml
# traefik.yml
experimental:
  plugins:
    abuseipdb:
      moduleName: github.com/aldy505/traefik-plugin-abuseipdb
      version: v0.1.0
```

### Dynamic configuration — direct mode

```yaml
# dynamic.yml
http:
  middlewares:
    abuseipdb:
      plugin:
        abuseipdb:
          mode: direct
          apiKey: "YOUR_ABUSEIPDB_API_KEY"
          abuseConfidenceScore: 75
          cacheTtl: 24h
          dailyLimit: 1000
          failurePolicy: open
```

### Dynamic configuration — blacklist mode

```yaml
# dynamic.yml
http:
  middlewares:
    abuseipdb:
      plugin:
        abuseipdb:
          mode: blacklist
          blacklist:
            path: /etc/traefik/abuseipdb-blacklist.txt
            refreshInterval: 60s
```

Attach the middleware to a router:

```yaml
http:
  routers:
    app:
      rule: Host(`app.example.com`)
      service: app
      middlewares:
        - abuseipdb
  services:
    app:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:8080
```

### Docker labels

```yaml
labels:
  - "traefik.http.middlewares.abuseipdb.plugin.abuseipdb.mode=direct"
  - "traefik.http.middlewares.abuseipdb.plugin.abuseipdb.apiKey=${ABUSEIPDB_API_KEY}"
  - "traefik.http.middlewares.abuseipdb.plugin.abuseipdb.abuseConfidenceScore=75"
  - "traefik.http.routers.app.middlewares=abuseipdb"
```

Compose interpolates `${ABUSEIPDB_API_KEY}` before Traefik sees the label.

## Configuration

### Top-level

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `mode` | `direct` \| `blacklist` | `direct` | Abuse source. |
| `apiKey` | string | — | AbuseIPDB API key. Required in direct mode. Sent in the `Key` header. |
| `apiBaseUrl` | string | `https://api.abuseipdb.com/api/v2` | API base URL, useful for a mock server. |
| `timeout` | duration | `5s` | Timeout for one API request. |
| `abuseConfidenceScore` | int | `75` | Block scores greater than or equal to this value (1–100). |
| `maxAgeInDays` | int | `30` | Report window sent to `/check` (1–365). |
| `cacheTtl` | duration | `24h` | Freshness window for a direct lookup. |
| `cacheCapacity` | int | `10000` | Maximum cached addresses. |
| `cacheFile` | string | `""` | Optional JSON snapshot restored at startup and written after each lookup. |
| `dailyLimit` | int | `1000` | Local cap on API calls per UTC day (free plan: 1000). |
| `failureCooldown` | duration | `30s` | Pause after an API failure to avoid hammering the API. `0s` disables. |
| `failurePolicy` | `open` \| `closed` | `open` | Behavior when no verdict is available. |
| `allowList` | list of IP/CIDR | `[]` | Addresses that are never checked. |
| `clientIpHeader` | string | `""` | Header used for the client IP, honored only for trusted peers. |
| `trustedProxies` | list of CIDR | `[]` | Reverse proxies allowed to set `clientIpHeader`. |
| `blockStatusCode` | int | `403` | Status returned for blocked requests. |
| `blockMessage` | string | `Forbidden\n` | Body returned for blocked requests. |
| `blacklist.path` | string | — | Plaintext blacklist path. Required in blacklist mode. |
| `blacklist.refreshInterval` | duration | `60s` | File change check interval. `0s` checks on every request. |

Durations accept Go syntax (`500ms`, `30s`, `24h`) or a bare number of seconds (`30`).

### Client IP and trusted proxies

By default only `RemoteAddr` is used. This is spoof-safe when clients connect directly to
Traefik. If Traefik sits behind a load balancer or CDN, set `clientIpHeader` and list the
proxy ranges in `trustedProxies`:

```yaml
clientIpHeader: X-Forwarded-For
trustedProxies:
  - 10.0.0.0/8
  - 192.168.0.0/16
```

For `X-Forwarded-For`, the middleware walks the chain from the closest hop outwards and picks
the first address that is not a trusted proxy. The header is ignored entirely when
`RemoteAddr` is not in `trustedProxies`. For any other header (for example `X-Real-Ip`), the
first value is used. Never trust a header on an internet-facing entrypoint: a client can set it
to any value.

### Direct mode: caching and rate limits

- A successful `/check` response is cached under the canonical IP for `cacheTtl`. Both clean
  and abusive scores are cached.
- Concurrent requests for the same IP share one API call.
- The plugin decrements a local daily counter before each call. It also reads
  `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset` from responses, and
  `Retry-After` from `429` responses. The effective quota is the lower of `dailyLimit` and the
  plan limit reported by the API.
- When the quota is exhausted or a `429` is received, no more calls are made until the reset
  time. Expired cache entries are reused if present; otherwise `failurePolicy` applies.
- After any API error, calls are paused for `failureCooldown`. This prevents an outage from
  draining the quota.
- Quota state is per middleware instance and is not persisted. Cache entries are persisted when
  `cacheFile` is set.

Set `dailyLimit` to the quota of your AbuseIPDB plan. If several middleware instances use the
same API key, each keeps its own counter; lower the per-instance limit or share a middleware
instance between routers.

### Blacklist mode: downloading the file

AbuseIPDB regenerates the blacklist every hour. Download the plaintext form atomically so the
plugin never reads a partially written file:

```bash
#!/bin/sh
set -eu

tmp="$(mktemp /etc/traefik/abuseipdb-blacklist.XXXXXX)"
curl -fsS \
  -H "Key: ${ABUSEIPDB_API_KEY}" \
  -H "Accept: text/plain" \
  "https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=90&limit=10000" \
  -o "$tmp"
mv "$tmp" /etc/traefik/abuseipdb-blacklist.txt
```

Run it hourly from cron or a sidecar. The response contains one IPv4 or IPv6 address per line.
The plugin also accepts blank lines and lines starting with `#`. Note the blacklist endpoint has
its own quota (5 requests/day on the free plan), so hourly refreshes fit comfortably.

```cron
17 * * * * /usr/local/bin/update-abuseipdb-blacklist
```

If the file is missing or cannot be parsed, the last successfully loaded list is kept. If no
list has ever loaded, `failurePolicy` applies. Set `failurePolicy: closed` only if blocking all
traffic when the list is unavailable is the desired failure mode.

## Behavior details

- Private, loopback, link-local, multicast, unspecified, CGNAT, documentation, and other
  special-purpose addresses are never sent to AbuseIPDB and are always allowed.
- `isWhitelisted` from AbuseIPDB is intentionally ignored; the
  [API guidance](https://docs.abuseipdb.com/api/v2#confidence-score) is to act on the
  confidence score.
- A score of `0` is cached like any other result, so clean addresses do not consume quota on
  every request.
- Blocked requests are logged to stderr as
  `abuseipdb: <middleware name>: blocked <ip> (<reason>)`.
- The plugin performs no network or file I/O in `New`, so Traefik startup and catalog
  validation do not depend on external services.

## Local development

```bash
git clone https://github.com/aldy505/traefik-plugin-abuseipdb
cd traefik-plugin-abuseipdb

go test ./...
$(go env GOPATH)/bin/yaegi test -v .   # after: go install github.com/traefik/yaegi/cmd/yaegi@v0.16.3

golangci-lint run
```

To run it against a local Traefik, place the checkout under a Go workspace layout:

```bash
mkdir -p plugins-local/src/github.com/aldy505
ln -s "$PWD" plugins-local/src/github.com/aldy505/traefik-plugin-abuseipdb
```

```yaml
# traefik.local.yml
experimental:
  localPlugins:
    abuseipdb:
      moduleName: github.com/aldy505/traefik-plugin-abuseipdb
```

Then run Traefik from the directory containing `plugins-local` and use the dynamic
configuration shown above.

## Limitations

- Yaegi plugins are experimental; Traefik loads them at startup and cannot hot-reload the plugin
  code.
- Direct mode is bounded by the AbuseIPDB plan. Cache aggressively and keep `dailyLimit` at or
  below your plan's `/check` quota.
- The plugin does not report abusive IPs back to AbuseIPDB; it only consumes data.
- IPv6 and IPv4 are treated as distinct addresses, except that IPv4-mapped IPv6 addresses are
  normalized to IPv4.

## License

MIT. See [LICENSE](LICENSE).
