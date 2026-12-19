package abuseipdb

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTTLCacheExpiry(t *testing.T) {
	cache := newTTLCache(time.Minute, 10, "")
	base := time.Unix(1700000000, 0)

	cache.put("1.2.3.4", 90, base)

	entry, fresh, exists := cache.get("1.2.3.4", base.Add(30*time.Second))
	if !exists || !fresh {
		t.Fatalf("expected fresh entry, got exists=%v fresh=%v", exists, fresh)
	}
	if entry.Score != 90 {
		t.Fatalf("score = %d, want 90", entry.Score)
	}

	entry, fresh, exists = cache.get("1.2.3.4", base.Add(2*time.Minute))
	if !exists {
		t.Fatal("expired entry should be retained for stale fallback")
	}
	if fresh {
		t.Fatal("entry should be expired")
	}
	if entry.Score != 90 {
		t.Fatalf("stale score = %d, want 90", entry.Score)
	}
}

func TestTTLCacheCapacity(t *testing.T) {
	cache := newTTLCache(time.Hour, 2, "")
	now := time.Now()

	cache.put("a", 1, now)
	cache.put("b", 2, now)
	cache.put("c", 3, now)

	cache.mu.Lock()
	length := len(cache.entries)
	cache.mu.Unlock()

	if length > 2 {
		t.Fatalf("cache length = %d, want <= 2", length)
	}
}

func TestTTLCachePersistsAndRestores(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "cache.json")
	cache := newTTLCache(time.Hour, 10, path)
	cache.put("1.2.3.4", 88, time.Now())

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("cache file missing: %v", err)
	}

	restored := newTTLCache(time.Hour, 10, path)
	entry, fresh, exists := restored.get("1.2.3.4", time.Now())
	if !exists || !fresh || entry.Score != 88 {
		t.Fatalf("restored entry = %+v exists=%v fresh=%v", entry, exists, fresh)
	}
}

func TestParseBlacklist(t *testing.T) {
	entries, err := parseBlacklist([]byte("# comment\n\n192.241.211.135\n2001:470:1:332::7\nnot-an-ip\n"))
	if err != nil {
		t.Fatalf("parseBlacklist() error = %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	if _, ok := entries["192.241.211.135"]; !ok {
		t.Fatal("IPv4 entry missing")
	}
	if _, ok := entries["2001:470:1:332::7"]; !ok {
		t.Fatal("IPv6 entry missing")
	}

	empty, err := parseBlacklist(nil)
	if err != nil {
		t.Fatalf("empty file error = %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("empty file entries = %d, want 0", len(empty))
	}

	if _, err := parseBlacklist([]byte("garbage\n")); err == nil {
		t.Fatal("expected error for file with no valid addresses")
	}
}

func TestRateLimiterDailyQuotaAndReset(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	limiter := newRateLimiter(2, now)

	if ok, newly := limiter.allow(now); !ok || newly {
		t.Fatalf("first allow = %v, %v", ok, newly)
	}
	if ok, _ := limiter.allow(now); !ok {
		t.Fatal("second allow should succeed")
	}

	ok, newly := limiter.allow(now)
	if ok {
		t.Fatal("third allow should fail")
	}
	if !newly {
		t.Fatal("exhaustion transition should be reported once")
	}
	if _, newly = limiter.allow(now); newly {
		t.Fatal("exhaustion transition reported twice")
	}

	nextDay := time.Date(2026, 12, 20, 0, 0, 1, 0, time.UTC)
	if ok, _ := limiter.allow(nextDay); !ok {
		t.Fatal("allow should succeed after UTC reset")
	}
}

func TestRateLimiterObservesHeaders(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	limiter := newRateLimiter(1000, now)

	limiter.observe(&rateLimitSnapshot{
		limit:        100,
		hasLimit:     true,
		remaining:    3,
		hasRemaining: true,
		reset:        time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC),
		hasReset:     true,
	}, now)

	for i := range 3 {
		if ok, _ := limiter.allow(now); !ok {
			t.Fatalf("allow %d should succeed", i)
		}
	}
	if ok, _ := limiter.allow(now); ok {
		t.Fatal("allow should fail after header-reported exhaustion")
	}
}

func TestRateLimiterMarkExhaustedUsesRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	limiter := newRateLimiter(100, now)
	limiter.markExhausted(&rateLimitSnapshot{retryAfter: time.Hour, hasRetryAfter: true}, now)

	if ok, _ := limiter.allow(now); ok {
		t.Fatal("allow should fail during Retry-After window")
	}
	if ok, _ := limiter.allow(now.Add(61 * time.Minute)); !ok {
		t.Fatal("allow should succeed after Retry-After window")
	}
}

func TestResolveClientIP(t *testing.T) {
	trusted, err := parseIPNets("trustedProxies", []string{"10.0.0.0/8"}, false)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.RemoteAddr = "10.9.8.7:1234"
	req.Header.Set("X-Forwarded-For", "8.8.8.8, 10.1.1.1")

	ip := resolveClientIP(req, "X-Forwarded-For", trusted)
	if ip == nil || ip.String() != "8.8.8.8" {
		t.Fatalf("client IP = %v, want 8.8.8.8", ip)
	}

	req.RemoteAddr = "9.9.9.9:1234"
	ip = resolveClientIP(req, "X-Forwarded-For", trusted)
	if ip == nil || ip.String() != "9.9.9.9" {
		t.Fatalf("untrusted client IP = %v, want 9.9.9.9", ip)
	}

	req.RemoteAddr = "10.9.8.7:1234"
	req.Header.Set("X-Real-Ip", "1.1.1.1")
	ip = resolveClientIP(req, "X-Real-Ip", trusted)
	if ip == nil || ip.String() != "1.1.1.1" {
		t.Fatalf("X-Real-Ip client IP = %v, want 1.1.1.1", ip)
	}
}

func TestParseIPNetsRejectsIndividualTrustedProxy(t *testing.T) {
	if _, err := parseIPNets("trustedProxies", []string{"10.0.0.1"}, false); err == nil {
		t.Fatal("expected error for non-CIDR trusted proxy")
	}
	if _, err := parseIPNets("allowList", []string{"10.0.0.1"}, true); err != nil {
		t.Fatalf("allowList individual IP error = %v", err)
	}
}
