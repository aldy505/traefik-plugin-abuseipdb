# AGENTS.md

## What this repository is

A Traefik middleware plugin (Yaegi, not compiled into Traefik) that blocks clients using
AbuseIPDB. The exported surface Traefik requires is:

- `type Config struct`
- `func CreateConfig() *Config`
- `func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error)`

Keep that signature intact.

## Layout

| File | Responsibility |
| --- | --- |
| `abuseipdb.go` | Config defaults/validation, middleware wiring, block decision |
| `client.go` | `GET /check` request, response decoding, rate-limit header parsing |
| `ratelimit.go` | Local daily quota, header observation, `429` handling |
| `cache.go` | Bounded TTL cache, optional atomic JSON persistence |
| `blacklist.go` | Plaintext blacklist parsing, mtime/size-based hot reload |
| `flight.go` | Per-IP singleflight so a burst consumes one API call |
| `ip.go` | Client IP resolution, trusted proxies, reserved-range filtering |
| `.traefik.yml` | Plugin Catalog manifest with `testData` |
| `README.md` | User-facing configuration and operational guidance |

## Commands

```bash
go test ./...                          # unit + integration tests (httptest, no network)
go vet ./...
golangci-lint run
yaegi test -v .                        # Yaegi interpretation, catches Yaegi-only failures
go mod tidy
```

Install the interpreter matching Traefik 3.x:

```bash
go install github.com/traefik/yaegi/cmd/yaegi@v0.16.3
```

CI runs `go test`, `golangci-lint`, and `yaegi test`.

## Yaegi constraints

Traefik interprets this package at runtime with Yaegi v0.16.3. Before adding code:

- No generics, no `any` aliases beyond `interface{}`, no new stdlib packages without checking
  Yaegi's symbol support.
- No cgo, no `//go:embed`, no plugin `init` side effects.
- `New` must not perform network or file I/O. The Plugin Catalog executes it during validation.
- Do not rely on method values (`t.Cleanup(server.Close)`); Yaegi misinterprets some of them.
  Wrap in a closure instead.
- Avoid `log/slog`, `maps`, `slices`, and other recent stdlib additions. Use plain `fmt.Fprintf`
  to stderr, which is the documented plugin logging path.

## Dependencies

The plugin intentionally has zero external dependencies. If a dependency becomes necessary, it
must be vendored (`go mod vendor`) and committed, because the Plugin Catalog fetches the module
from the Go proxy and Traefik loads vendored packages. Prefer a dependency-free implementation;
adding `bbolt`, `sqlite`, or a large framework is very likely to break under Yaegi.

## Behavior contracts

- Private/reserved addresses and `allowList` entries bypass all lookups.
- Direct mode: fresh cache → singleflight → local quota → API. Expired entries are a stale
  fallback before `failurePolicy`.
- Blacklist mode: reload when stat succeeds and size/mtime changed; on read/parse failure keep
  the last good list.
- `failurePolicy` defaults to `open`. Never block on a failed lookup unless it is `closed`.
- The AbuseIPDB key travels in the `Key` header only. Do not move it to the query string.
- IPv4-mapped IPv6 addresses normalize to IPv4 in cache keys and blacklist lookups.

## Testing

- Tests use `httptest` servers; never call the real AbuseIPDB API.
- Keep tests deterministic: inject synthetic `time.Time` values into cache/limiter helpers
  instead of sleeping. Blacklist reloads use `refreshInterval: 0s`.
- `go test` and `yaegi test -v .` must both pass before a change is complete.
- When changing response behavior, update the assertions in `abuseipdb_test.go` (status, body,
  API call count, queried IP).

## Release checklist

1. `make test` and `yaegi test -v .`.
2. `go mod tidy` must not change `go.mod`.
3. Commit, tag `vX.Y.Z`, push the tag.
4. Ensure the GitHub repository has the `traefik-plugin` topic and `.traefik.yml` is valid.
5. If dependencies were added, commit `vendor/`.
