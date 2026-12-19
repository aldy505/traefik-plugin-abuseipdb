// Package abuseipdb provides a Traefik middleware that blocks abusive clients
// using AbuseIPDB, either by direct API lookups or by a plaintext blacklist file.
package abuseipdb

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	modeDirect    = "direct"
	modeBlacklist = "blacklist"

	policyOpen   = "open"
	policyClosed = "closed"

	defaultAPIBaseURL = "https://api.abuseipdb.com/api/v2"
	defaultBlockBody  = "Forbidden\n"
	userAgent         = "traefik-plugin-abuseipdb/0.1.0"
)

// Config is the plugin configuration.
type Config struct {
	// Mode selects the abuse source: "direct" or "blacklist". Defaults to "direct".
	Mode string `json:"mode" mapstructure:"mode"`

	// APIKey is the AbuseIPDB API key. Required in direct mode.
	APIKey string `json:"apiKey" mapstructure:"apiKey"`

	// APIBaseURL overrides the AbuseIPDB API base URL. Defaults to the public API.
	APIBaseURL string `json:"apiBaseUrl" mapstructure:"apiBaseUrl"`

	// Timeout bounds a single AbuseIPDB API request. Defaults to 5s.
	Timeout string `json:"timeout" mapstructure:"timeout"`

	// AbuseConfidenceScore is the minimum score (1-100) that blocks an address.
	// Defaults to 75.
	AbuseConfidenceScore int `json:"abuseConfidenceScore" mapstructure:"abuseConfidenceScore"`

	// MaxAgeInDays bounds the reports considered by the check endpoint (1-365).
	// Defaults to 30.
	MaxAgeInDays int `json:"maxAgeInDays" mapstructure:"maxAgeInDays"`

	// CacheTTL is how long a direct lookup result is cached. Defaults to 24h.
	CacheTTL string `json:"cacheTtl" mapstructure:"cacheTtl"`

	// CacheCapacity is the maximum number of cached addresses. Defaults to 10000.
	CacheCapacity int `json:"cacheCapacity" mapstructure:"cacheCapacity"`

	// CacheFile persists direct lookup results across restarts when set.
	CacheFile string `json:"cacheFile" mapstructure:"cacheFile"`

	// DailyLimit caps direct API calls per UTC day. Defaults to 1000, the free plan limit.
	DailyLimit int `json:"dailyLimit" mapstructure:"dailyLimit"`

	// FailureCooldown suppresses API calls after a failure. Defaults to 30s.
	FailureCooldown string `json:"failureCooldown" mapstructure:"failureCooldown"`

	// FailurePolicy is "open" (allow) or "closed" (block) when no verdict is available.
	// Defaults to "open".
	FailurePolicy string `json:"failurePolicy" mapstructure:"failurePolicy"`

	// AllowList contains IPs or CIDRs that are never checked.
	AllowList []string `json:"allowList" mapstructure:"allowList"`

	// ClientIPHeader is an optional header (for example X-Forwarded-For) used to
	// resolve the client IP. It is only honored when the peer is in TrustedProxies.
	ClientIPHeader string `json:"clientIpHeader" mapstructure:"clientIpHeader"`

	// TrustedProxies lists CIDRs of reverse proxies allowed to set ClientIPHeader.
	TrustedProxies []string `json:"trustedProxies" mapstructure:"trustedProxies"`

	// BlockStatusCode is the response status for blocked requests. Defaults to 403.
	BlockStatusCode int `json:"blockStatusCode" mapstructure:"blockStatusCode"`

	// BlockMessage is the response body for blocked requests. Defaults to "Forbidden\n".
	BlockMessage string `json:"blockMessage" mapstructure:"blockMessage"`

	// Blacklist configures blacklist mode.
	Blacklist BlacklistConfig `json:"blacklist" mapstructure:"blacklist"`
}

// BlacklistConfig configures the plaintext blacklist file.
type BlacklistConfig struct {
	// Path is the file containing one IP address per line.
	Path string `json:"path" mapstructure:"path"`

	// RefreshInterval is how often the file is checked for changes. Defaults to 60s.
	// A zero value checks on every request.
	RefreshInterval string `json:"refreshInterval" mapstructure:"refreshInterval"`
}

// CreateConfig creates the default plugin configuration.
func CreateConfig() *Config {
	return &Config{
		Mode:                 modeDirect,
		APIBaseURL:           defaultAPIBaseURL,
		Timeout:              "5s",
		AbuseConfidenceScore: 75,
		MaxAgeInDays:         30,
		CacheTTL:             "24h",
		CacheCapacity:        10000,
		DailyLimit:           1000,
		FailureCooldown:      "30s",
		FailurePolicy:        policyOpen,
		BlockStatusCode:      http.StatusForbidden,
		BlockMessage:         defaultBlockBody,
		Blacklist: BlacklistConfig{
			RefreshInterval: "60s",
		},
	}
}

// AbuseIPDB is the Traefik middleware.
type AbuseIPDB struct {
	next    http.Handler
	name    string
	config  *Config
	trusted []*net.IPNet
	allow   []*net.IPNet

	api       *apiClient
	cache     *ttlCache
	limiter   *rateLimiter
	flights   *flightGroup
	blacklist *blacklistStore

	threshold  int
	failClosed bool
	statusCode int
	body       string
	cooldown   time.Duration

	failMu    sync.Mutex
	failUntil time.Time

	logMu      sync.Mutex
	lastErrLog time.Time
}

// New creates a new middleware instance.
func New(_ context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	if next == nil {
		return nil, fmt.Errorf("abuseipdb: next handler is nil")
	}
	if config == nil {
		config = CreateConfig()
	}

	mode := strings.ToLower(strings.TrimSpace(config.Mode))
	if mode == "" {
		mode = modeDirect
	}
	if mode != modeDirect && mode != modeBlacklist {
		return nil, fmt.Errorf("abuseipdb: invalid mode %q, want %q or %q", config.Mode, modeDirect, modeBlacklist)
	}

	threshold := config.AbuseConfidenceScore
	if threshold < 1 || threshold > 100 {
		return nil, fmt.Errorf("abuseipdb: abuseConfidenceScore must be between 1 and 100, got %d", config.AbuseConfidenceScore)
	}

	policy := strings.ToLower(strings.TrimSpace(config.FailurePolicy))
	if policy == "" {
		policy = policyOpen
	}
	if policy != policyOpen && policy != policyClosed {
		return nil, fmt.Errorf("abuseipdb: invalid failurePolicy %q, want %q or %q", config.FailurePolicy, policyOpen, policyClosed)
	}

	statusCode := config.BlockStatusCode
	if statusCode == 0 {
		statusCode = http.StatusForbidden
	}
	if statusCode < 100 || statusCode > 599 {
		return nil, fmt.Errorf("abuseipdb: blockStatusCode must be a valid HTTP status, got %d", statusCode)
	}

	body := config.BlockMessage
	if body == "" {
		body = defaultBlockBody
	}

	timeout, err := parseDuration("timeout", config.Timeout, 5*time.Second, false)
	if err != nil {
		return nil, err
	}

	cooldown, err := parseDuration("failureCooldown", config.FailureCooldown, 30*time.Second, true)
	if err != nil {
		return nil, err
	}

	allow, err := parseIPNets("allowList", config.AllowList, true)
	if err != nil {
		return nil, err
	}

	trusted, err := parseIPNets("trustedProxies", config.TrustedProxies, false)
	if err != nil {
		return nil, err
	}

	header := strings.TrimSpace(config.ClientIPHeader)
	if header != "" && len(trusted) == 0 {
		return nil, fmt.Errorf("abuseipdb: clientIpHeader requires at least one trustedProxies entry")
	}

	a := &AbuseIPDB{
		next:       next,
		name:       name,
		config:     config,
		trusted:    trusted,
		allow:      allow,
		threshold:  threshold,
		failClosed: policy == policyClosed,
		statusCode: statusCode,
		body:       body,
		cooldown:   cooldown,
	}

	switch mode {
	case modeDirect:
		if strings.TrimSpace(config.APIKey) == "" {
			return nil, fmt.Errorf("abuseipdb: apiKey is required in direct mode")
		}
		if config.MaxAgeInDays < 1 || config.MaxAgeInDays > 365 {
			return nil, fmt.Errorf("abuseipdb: maxAgeInDays must be between 1 and 365, got %d", config.MaxAgeInDays)
		}
		if config.DailyLimit < 1 {
			return nil, fmt.Errorf("abuseipdb: dailyLimit must be greater than zero, got %d", config.DailyLimit)
		}

		cacheTTL, err := parseDuration("cacheTtl", config.CacheTTL, 24*time.Hour, false)
		if err != nil {
			return nil, err
		}
		if cacheTTL < time.Millisecond {
			return nil, fmt.Errorf("abuseipdb: cacheTtl must be at least 1ms")
		}

		if config.CacheCapacity < 1 {
			return nil, fmt.Errorf("abuseipdb: cacheCapacity must be greater than zero, got %d", config.CacheCapacity)
		}

		baseURL := strings.TrimRight(strings.TrimSpace(config.APIBaseURL), "/")
		if baseURL == "" {
			baseURL = defaultAPIBaseURL
		}

		a.api = &apiClient{
			baseURL:      baseURL,
			apiKey:       config.APIKey,
			maxAgeInDays: config.MaxAgeInDays,
			client:       &http.Client{Timeout: timeout},
		}
		a.cache = newTTLCache(cacheTTL, config.CacheCapacity, config.CacheFile)
		a.limiter = newRateLimiter(config.DailyLimit, time.Now())
		a.flights = newFlightGroup()

	case modeBlacklist:
		path := strings.TrimSpace(config.Blacklist.Path)
		if path == "" {
			return nil, fmt.Errorf("abuseipdb: blacklist.path is required in blacklist mode")
		}
		refresh, err := parseDuration("blacklist.refreshInterval", config.Blacklist.RefreshInterval, 60*time.Second, true)
		if err != nil {
			return nil, err
		}
		a.blacklist = &blacklistStore{
			path:     path,
			interval: refresh,
		}
	}

	return a, nil
}

// ServeHTTP implements http.Handler.
func (a *AbuseIPDB) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	ip := a.clientIP(req)
	if ip == nil || isNonPublic(ip) || a.isAllowed(ip) {
		a.next.ServeHTTP(rw, req)
		return
	}

	blocked, reason := a.isBlocked(ip)
	if !blocked {
		a.next.ServeHTTP(rw, req)
		return
	}

	logf("%s: blocked %s (%s)", a.name, ip.String(), reason)

	rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
	rw.Header().Set("X-Content-Type-Options", "nosniff")
	rw.WriteHeader(a.statusCode)
	_, _ = io.WriteString(rw, a.body)
}

func (a *AbuseIPDB) isBlocked(ip net.IP) (bool, string) {
	if a.blacklist != nil {
		found, err := a.blacklist.contains(ip, time.Now())
		if err != nil {
			a.logLookupError(err)
			if a.failClosed {
				return true, "blacklist unavailable, fail-closed"
			}
			return false, ""
		}
		if found {
			return true, "blacklist match"
		}
		return false, ""
	}

	score, ok := a.score(ip)
	if !ok {
		if a.failClosed {
			return true, "no AbuseIPDB verdict, fail-closed"
		}
		return false, ""
	}
	if score >= a.threshold {
		return true, fmt.Sprintf("abuse score %d >= %d", score, a.threshold)
	}
	return false, ""
}

func (a *AbuseIPDB) score(ip net.IP) (int, bool) {
	key := ipKey(ip)
	now := time.Now()

	if entry, fresh, _ := a.cache.get(key, now); fresh {
		return entry.Score, true
	}

	outcome, err := a.flights.do(key, func() (lookupOutcome, error) {
		callNow := time.Now()
		if entry, fresh, _ := a.cache.get(key, callNow); fresh {
			return lookupOutcome{score: entry.Score, ok: true}, nil
		}

		stale, _, hasStale := a.cache.get(key, callNow)

		if a.inCooldown(callNow) {
			if hasStale {
				return lookupOutcome{score: stale.Score, ok: true}, errInCooldown
			}
			return lookupOutcome{}, errInCooldown
		}

		allowed, newlyExhausted := a.limiter.allow(callNow)
		if newlyExhausted {
			logf("%s: daily API quota exhausted, using cached results until reset", a.name)
		}
		if !allowed {
			if hasStale {
				return lookupOutcome{score: stale.Score, ok: true}, errQuotaExhausted
			}
			return lookupOutcome{}, errQuotaExhausted
		}

		result, snapshot, err := a.api.check(ip.String())
		if snapshot != nil {
			a.limiter.observe(snapshot, time.Now())
			if snapshot.rateLimited {
				a.limiter.markExhausted(snapshot, time.Now())
			}
		}
		if err != nil {
			a.setCooldown(time.Now())
			if hasStale {
				return lookupOutcome{score: stale.Score, ok: true}, err
			}
			return lookupOutcome{}, err
		}

		score := result.score
		if !result.public {
			score = 0
		}
		a.cache.put(key, score, time.Now())
		return lookupOutcome{score: score, ok: true}, nil
	})

	if err != nil {
		a.logLookupError(err)
	}
	return outcome.score, outcome.ok
}

func (a *AbuseIPDB) clientIP(req *http.Request) net.IP {
	return resolveClientIP(req, a.config.ClientIPHeader, a.trusted)
}

func (a *AbuseIPDB) isAllowed(ip net.IP) bool {
	for _, network := range a.allow {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func (a *AbuseIPDB) inCooldown(now time.Time) bool {
	a.failMu.Lock()
	defer a.failMu.Unlock()
	return now.Before(a.failUntil)
}

func (a *AbuseIPDB) setCooldown(now time.Time) {
	if a.cooldown <= 0 {
		return
	}
	a.failMu.Lock()
	a.failUntil = now.Add(a.cooldown)
	a.failMu.Unlock()
}

func (a *AbuseIPDB) logLookupError(err error) {
	a.logMu.Lock()
	defer a.logMu.Unlock()

	if time.Since(a.lastErrLog) < time.Minute {
		return
	}
	a.lastErrLog = time.Now()
	logf("%s: %v", a.name, err)
}

func parseDuration(name, value string, fallback time.Duration, allowZero bool) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback, nil
	}

	duration, err := time.ParseDuration(value)
	if err != nil {
		seconds, convErr := strconv.Atoi(value)
		if convErr != nil {
			return 0, fmt.Errorf("abuseipdb: invalid %s %q", name, value)
		}
		duration = time.Duration(seconds) * time.Second
	}

	if duration < 0 || (duration == 0 && !allowZero) {
		return 0, fmt.Errorf("abuseipdb: invalid %s %q", name, value)
	}
	return duration, nil
}

func logf(format string, args ...interface{}) {
	_, _ = fmt.Fprintf(os.Stderr, "abuseipdb: "+format+"\n", args...)
}
