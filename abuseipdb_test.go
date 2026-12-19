package abuseipdb

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeAPI struct {
	server  *httptest.Server
	score   int
	status  int
	headers http.Header

	hits int32
	mu   sync.Mutex
	seen []string
	raw  []string
	keys []string
}

func newFakeAPI(t *testing.T, score int) *fakeAPI {
	t.Helper()
	api := &fakeAPI{
		score:   score,
		headers: make(http.Header),
	}
	api.server = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		atomic.AddInt32(&api.hits, 1)
		api.mu.Lock()
		api.seen = append(api.seen, req.URL.Query().Get("ipAddress"))
		api.raw = append(api.raw, req.URL.RawQuery)
		api.keys = append(api.keys, req.Header.Get("Key"))
		api.mu.Unlock()

		for key, values := range api.headers {
			for _, value := range values {
				rw.Header().Add(key, value)
			}
		}

		if api.status != 0 {
			rw.WriteHeader(api.status)
			_, _ = rw.Write([]byte(`{"errors":[{"detail":"fake failure","status":500}]}`))
			return
		}

		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(checkResponse{
			Data: checkData{IsPublic: true, AbuseConfidenceScore: api.score},
		})
	}))
	t.Cleanup(func() {
		api.server.Close()
	})
	return api
}

func (f *fakeAPI) calls() int {
	return int(atomic.LoadInt32(&f.hits))
}

func (f *fakeAPI) queried() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.seen))
	copy(out, f.seen)
	return out
}

func (f *fakeAPI) rawQueries() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.raw))
	copy(out, f.raw)
	return out
}

func (f *fakeAPI) apiKeys() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.keys))
	copy(out, f.keys)
	return out
}

func directConfig(api *fakeAPI) *Config {
	cfg := CreateConfig()
	cfg.APIKey = "test-key"
	cfg.APIBaseURL = api.server.URL
	return cfg
}

func mustNew(t *testing.T, cfg *Config, next http.Handler) *AbuseIPDB {
	t.Helper()
	handler, err := New(context.Background(), next, cfg, "test-plugin")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	middleware, ok := handler.(*AbuseIPDB)
	if !ok {
		t.Fatalf("New() returned %T", handler)
	}
	return middleware
}

func nextCounter(calls *int32) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(calls, 1)
		rw.WriteHeader(http.StatusNoContent)
	})
}

func perform(handler http.Handler, remote string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.RemoteAddr = remote
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}

func TestDirectBlocksAndCaches(t *testing.T) {
	api := newFakeAPI(t, 100)
	var nextCalls int32
	handler := mustNew(t, directConfig(api), nextCounter(&nextCalls))

	response := perform(handler, "8.8.8.8:1234", nil)
	if response.Code != http.StatusForbidden {
		t.Fatalf("first request status = %d, want 403", response.Code)
	}

	response = perform(handler, "8.8.8.8:9999", nil)
	if response.Code != http.StatusForbidden {
		t.Fatalf("cached request status = %d, want 403", response.Code)
	}

	if api.calls() != 1 {
		t.Fatalf("API calls = %d, want 1", api.calls())
	}
	if atomic.LoadInt32(&nextCalls) != 0 {
		t.Fatalf("next handler calls = %d, want 0", nextCalls)
	}
	if got := api.queried(); len(got) != 1 || got[0] != "8.8.8.8" {
		t.Fatalf("API queried %v, want [8.8.8.8]", got)
	}
}

func TestDirectAllowsBelowThreshold(t *testing.T) {
	api := newFakeAPI(t, 74)
	var nextCalls int32
	handler := mustNew(t, directConfig(api), nextCounter(&nextCalls))

	response := perform(handler, "8.8.8.8:1234", nil)
	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", response.Code)
	}
	if atomic.LoadInt32(&nextCalls) != 1 {
		t.Fatalf("next handler calls = %d, want 1", nextCalls)
	}
}

func TestDirectFailurePolicy(t *testing.T) {
	t.Run("open", func(t *testing.T) {
		api := newFakeAPI(t, 0)
		api.status = http.StatusInternalServerError
		var nextCalls int32
		handler := mustNew(t, directConfig(api), nextCounter(&nextCalls))

		response := perform(handler, "8.8.8.8:1234", nil)
		if response.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", response.Code)
		}
		if atomic.LoadInt32(&nextCalls) != 1 {
			t.Fatalf("next handler calls = %d, want 1", nextCalls)
		}
	})

	t.Run("closed", func(t *testing.T) {
		api := newFakeAPI(t, 0)
		api.status = http.StatusInternalServerError
		cfg := directConfig(api)
		cfg.FailurePolicy = "closed"
		handler := mustNew(t, cfg, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("next handler must not be called")
		}))

		response := perform(handler, "8.8.8.8:1234", nil)
		if response.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", response.Code)
		}
	})
}

func TestDirectDailyLimitRespected(t *testing.T) {
	api := newFakeAPI(t, 0)
	cfg := directConfig(api)
	cfg.DailyLimit = 1
	var nextCalls int32
	handler := mustNew(t, cfg, nextCounter(&nextCalls))

	perform(handler, "8.8.8.8:1234", nil)
	perform(handler, "1.1.1.1:1234", nil)

	if api.calls() != 1 {
		t.Fatalf("API calls = %d, want 1 (daily limit)", api.calls())
	}
	if atomic.LoadInt32(&nextCalls) != 2 {
		t.Fatalf("next handler calls = %d, want 2", nextCalls)
	}
}

func TestDirectRateLimitResponseStopsLookups(t *testing.T) {
	api := newFakeAPI(t, 0)
	api.status = http.StatusTooManyRequests
	api.headers.Set("Retry-After", "3600")
	api.headers.Set("X-RateLimit-Remaining", "0")

	cfg := directConfig(api)
	var nextCalls int32
	handler := mustNew(t, cfg, nextCounter(&nextCalls))

	response := perform(handler, "8.8.8.8:1234", nil)
	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 (fail open)", response.Code)
	}

	perform(handler, "1.1.1.1:1234", nil)
	if api.calls() != 1 {
		t.Fatalf("API calls = %d, want 1", api.calls())
	}
}

func TestDirectUsesStaleCacheWhenQuotaExhausted(t *testing.T) {
	api := newFakeAPI(t, 100)
	cfg := directConfig(api)
	cfg.DailyLimit = 1
	cfg.CacheTTL = "1ms"
	var nextCalls int32
	handler := mustNew(t, cfg, nextCounter(&nextCalls))

	if code := perform(handler, "8.8.8.8:1234", nil).Code; code != http.StatusForbidden {
		t.Fatalf("first status = %d, want 403", code)
	}

	// Expire the entry; quota is now exhausted, so the stale value must be
	// reused instead of failing open.
	handler.cache.mu.Lock()
	handler.cache.entries["8.8.8.8"] = cacheEntry{
		Score:     100,
		ExpiresAt: time.Now().Add(-time.Hour).UnixNano(),
	}
	handler.cache.mu.Unlock()

	if code := perform(handler, "8.8.8.8:1234", nil).Code; code != http.StatusForbidden {
		t.Fatalf("stale status = %d, want 403", code)
	}
	if api.calls() != 1 {
		t.Fatalf("API calls = %d, want 1", api.calls())
	}
	if atomic.LoadInt32(&nextCalls) != 0 {
		t.Fatalf("next handler calls = %d, want 0", nextCalls)
	}
}

func TestDirectCachePersistence(t *testing.T) {
	api := newFakeAPI(t, 100)
	cfg := directConfig(api)
	cfg.CacheFile = filepath.Join(t.TempDir(), "cache.json")

	first := mustNew(t, cfg, nextCounter(new(int32)))
	if code := perform(first, "8.8.8.8:1234", nil).Code; code != http.StatusForbidden {
		t.Fatalf("first status = %d, want 403", code)
	}
	if _, err := os.Stat(cfg.CacheFile); err != nil {
		t.Fatalf("cache file not written: %v", err)
	}

	second := mustNew(t, cfg, nextCounter(new(int32)))
	if code := perform(second, "8.8.8.8:1234", nil).Code; code != http.StatusForbidden {
		t.Fatalf("restored status = %d, want 403", code)
	}
	if api.calls() != 1 {
		t.Fatalf("API calls = %d, want 1", api.calls())
	}
}

func TestBlacklistMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blacklist.txt")
	content := "192.241.211.135\n2001:470:1:332::7\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := CreateConfig()
	cfg.Mode = modeBlacklist
	cfg.Blacklist.Path = path
	cfg.Blacklist.RefreshInterval = "0s"

	var nextCalls int32
	handler := mustNew(t, cfg, nextCounter(&nextCalls))

	if code := perform(handler, "192.241.211.135:443", nil).Code; code != http.StatusForbidden {
		t.Fatalf("IPv4 status = %d, want 403", code)
	}
	if code := perform(handler, "[2001:470:1:332::7]:443", nil).Code; code != http.StatusForbidden {
		t.Fatalf("IPv6 status = %d, want 403", code)
	}
	if code := perform(handler, "8.8.8.8:443", nil).Code; code != http.StatusNoContent {
		t.Fatalf("unknown IP status = %d, want 204", code)
	}

	if err := os.WriteFile(path, []byte("8.8.8.8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := perform(handler, "192.241.211.135:443", nil).Code; code != http.StatusNoContent {
		t.Fatalf("after reload status = %d, want 204", code)
	}
}

func TestBlacklistMissingFileHonorsFailurePolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.txt")

	open := CreateConfig()
	open.Mode = modeBlacklist
	open.Blacklist.Path = path
	var nextCalls int32
	handler := mustNew(t, open, nextCounter(&nextCalls))
	if code := perform(handler, "8.8.8.8:443", nil).Code; code != http.StatusNoContent {
		t.Fatalf("open policy status = %d, want 204", code)
	}

	closed := CreateConfig()
	closed.Mode = modeBlacklist
	closed.Blacklist.Path = path
	closed.FailurePolicy = "closed"
	handler = mustNew(t, closed, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("next handler must not be called")
	}))
	if code := perform(handler, "8.8.8.8:443", nil).Code; code != http.StatusForbidden {
		t.Fatalf("closed policy status = %d, want 403", code)
	}
}

func TestBlacklistKeepsLastGoodListOnParseError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blacklist.txt")
	if err := os.WriteFile(path, []byte("1.2.3.4\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := CreateConfig()
	cfg.Mode = modeBlacklist
	cfg.Blacklist.Path = path
	cfg.Blacklist.RefreshInterval = "0s"
	var nextCalls int32
	handler := mustNew(t, cfg, nextCounter(&nextCalls))

	if code := perform(handler, "1.2.3.4:443", nil).Code; code != http.StatusForbidden {
		t.Fatalf("initial status = %d, want 403", code)
	}

	if err := os.WriteFile(path, []byte("not-an-ip\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := perform(handler, "1.2.3.4:443", nil).Code; code != http.StatusForbidden {
		t.Fatalf("status after bad reload = %d, want 403", code)
	}
}

func TestBlacklistCustomBlockResponse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blacklist.txt")
	if err := os.WriteFile(path, []byte("1.2.3.4\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := CreateConfig()
	cfg.Mode = modeBlacklist
	cfg.Blacklist.Path = path
	cfg.BlockStatusCode = http.StatusTeapot
	cfg.BlockMessage = "go away\n"
	handler := mustNew(t, cfg, nextCounter(new(int32)))

	response := perform(handler, "1.2.3.4:443", nil)
	if response.Code != http.StatusTeapot {
		t.Fatalf("status = %d, want 418", response.Code)
	}
	if response.Body.String() != "go away\n" {
		t.Fatalf("body = %q, want %q", response.Body.String(), "go away\n")
	}
}

func TestNonPublicAndAllowListAreNotLookedUp(t *testing.T) {
	api := newFakeAPI(t, 100)
	cfg := directConfig(api)
	cfg.AllowList = []string{"8.8.8.0/24"}
	var nextCalls int32
	handler := mustNew(t, cfg, nextCounter(&nextCalls))

	cases := []string{
		"192.168.1.10:1234",
		"10.0.0.1:1234",
		"127.0.0.1:1234",
		"[::1]:1234",
		"[fe80::1]:1234",
		"[::ffff:127.0.0.1]:1234",
		"8.8.8.8:1234",
	}
	for _, remote := range cases {
		if code := perform(handler, remote, nil).Code; code != http.StatusNoContent {
			t.Fatalf("%s status = %d, want 204", remote, code)
		}
	}

	if api.calls() != 0 {
		t.Fatalf("API calls = %d, want 0", api.calls())
	}
}

func TestTrustedProxyHeader(t *testing.T) {
	api := newFakeAPI(t, 0)
	cfg := directConfig(api)
	cfg.ClientIPHeader = "X-Forwarded-For"
	cfg.TrustedProxies = []string{"10.0.0.0/8"}
	var nextCalls int32
	handler := mustNew(t, cfg, nextCounter(&nextCalls))

	perform(handler, "10.1.2.3:443", map[string]string{
		"X-Forwarded-For": "8.8.8.8, 10.1.2.3",
	})
	perform(handler, "9.9.9.9:443", map[string]string{
		"X-Forwarded-For": "1.2.3.4",
	})

	got := api.queried()
	if len(got) != 2 {
		t.Fatalf("API queries = %v, want 2 entries", got)
	}
	if got[0] != "8.8.8.8" {
		t.Fatalf("first query = %q, want 8.8.8.8", got[0])
	}
	if got[1] != "9.9.9.9" {
		t.Fatalf("second query = %q, want 9.9.9.9 (untrusted peer must be used)", got[1])
	}
}

func TestIPv4MappedAddressMatchesBlacklist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blacklist.txt")
	if err := os.WriteFile(path, []byte("1.2.3.4\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := CreateConfig()
	cfg.Mode = modeBlacklist
	cfg.Blacklist.Path = path
	handler := mustNew(t, cfg, nextCounter(new(int32)))

	if code := perform(handler, "[::ffff:1.2.3.4]:443", nil).Code; code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", code)
	}
}

func TestNewValidation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{name: "invalid mode", mutate: func(c *Config) { c.Mode = "nope" }},
		{name: "missing api key", mutate: func(c *Config) { c.APIKey = "" }},
		{name: "invalid threshold", mutate: func(c *Config) { c.AbuseConfidenceScore = 101 }},
		{name: "invalid max age", mutate: func(c *Config) { c.MaxAgeInDays = 0 }},
		{name: "invalid daily limit", mutate: func(c *Config) { c.DailyLimit = 0 }},
		{name: "invalid cache ttl", mutate: func(c *Config) { c.CacheTTL = "0s" }},
		{name: "invalid timeout", mutate: func(c *Config) { c.Timeout = "soon" }},
		{name: "invalid allow list", mutate: func(c *Config) { c.AllowList = []string{"not-an-ip"} }},
		{name: "invalid failure policy", mutate: func(c *Config) { c.FailurePolicy = "sometimes" }},
		{name: "header without trusted proxies", mutate: func(c *Config) { c.ClientIPHeader = "X-Forwarded-For" }},
		{name: "missing blacklist path", mutate: func(c *Config) { c.Mode = "blacklist" }},
		{name: "invalid block status", mutate: func(c *Config) { c.BlockStatusCode = 42 }},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := CreateConfig()
			cfg.APIKey = "test-key"
			cfg.BlockStatusCode = http.StatusForbidden
			test.mutate(cfg)
			if _, err := New(context.Background(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), cfg, "test"); err == nil {
				t.Fatal("New() error = nil, want error")
			}
		})
	}
}

func TestAPIKeyIsSentAsHeaderNotQuery(t *testing.T) {
	api := newFakeAPI(t, 0)
	cfg := directConfig(api)
	var nextCalls int32
	handler := mustNew(t, cfg, nextCounter(&nextCalls))

	perform(handler, "8.8.8.8:1234", nil)

	if got := api.apiKeys(); len(got) != 1 || got[0] != "test-key" {
		t.Fatalf("Key header = %v, want [test-key]", got)
	}
	if got := api.rawQueries(); len(got) != 1 || strings.Contains(got[0], "test-key") {
		t.Fatalf("query = %v, key must not appear in URL", got)
	}
}
