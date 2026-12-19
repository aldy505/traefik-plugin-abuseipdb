package abuseipdb

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var (
	errQuotaExhausted = errors.New("abuseipdb: daily API quota exhausted")
	errInCooldown     = errors.New("abuseipdb: API lookup suppressed by failure cooldown")
)

type apiClient struct {
	baseURL      string
	apiKey       string
	maxAgeInDays int
	client       *http.Client
}

type lookupResult struct {
	score  int
	public bool
}

type lookupOutcome struct {
	score int
	ok    bool
}

type checkResponse struct {
	Data checkData `json:"data"`
}

type checkData struct {
	IsPublic             bool `json:"isPublic"`
	AbuseConfidenceScore int  `json:"abuseConfidenceScore"`
}

type rateLimitSnapshot struct {
	limit         int
	hasLimit      bool
	remaining     int
	hasRemaining  bool
	reset         time.Time
	hasReset      bool
	retryAfter    time.Duration
	hasRetryAfter bool
	rateLimited   bool
}

func (c *apiClient) check(address string) (lookupResult, *rateLimitSnapshot, error) {
	endpoint, err := url.Parse(c.baseURL + "/check")
	if err != nil {
		return lookupResult{}, nil, fmt.Errorf("abuseipdb: invalid API base URL: %w", err)
	}

	query := endpoint.Query()
	query.Set("ipAddress", address)
	query.Set("maxAgeInDays", strconv.Itoa(c.maxAgeInDays))
	endpoint.RawQuery = query.Encode()

	req, err := http.NewRequest(http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return lookupResult{}, nil, fmt.Errorf("abuseipdb: building request: %w", err)
	}
	req.Header.Set("Key", c.apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.client.Do(req)
	if err != nil {
		return lookupResult{}, nil, fmt.Errorf("abuseipdb: request failed: %w", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	snapshot := parseRateLimitHeaders(resp.Header)

	if resp.StatusCode == http.StatusTooManyRequests {
		snapshot.rateLimited = true
		message := readErrorBody(resp.Body)
		return lookupResult{}, snapshot, fmt.Errorf("abuseipdb: rate limited (429): %s", message)
	}
	if resp.StatusCode != http.StatusOK {
		message := readErrorBody(resp.Body)
		return lookupResult{}, snapshot, fmt.Errorf("abuseipdb: unexpected status %d: %s", resp.StatusCode, message)
	}

	var payload checkResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return lookupResult{}, snapshot, fmt.Errorf("abuseipdb: decoding response: %w", err)
	}

	score := payload.Data.AbuseConfidenceScore
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	return lookupResult{score: score, public: payload.Data.IsPublic}, snapshot, nil
}

func parseRateLimitHeaders(header http.Header) *rateLimitSnapshot {
	snapshot := &rateLimitSnapshot{}

	if value, err := strconv.Atoi(header.Get("X-RateLimit-Limit")); err == nil && value >= 0 {
		snapshot.limit = value
		snapshot.hasLimit = true
	}
	if value, err := strconv.Atoi(header.Get("X-RateLimit-Remaining")); err == nil && value >= 0 {
		snapshot.remaining = value
		snapshot.hasRemaining = true
	}
	if value, err := strconv.ParseInt(header.Get("X-RateLimit-Reset"), 10, 64); err == nil && value > 0 {
		snapshot.reset = time.Unix(value, 0)
		snapshot.hasReset = true
	}
	if raw := header.Get("Retry-After"); raw != "" {
		if seconds, err := strconv.Atoi(raw); err == nil && seconds >= 0 {
			snapshot.retryAfter = time.Duration(seconds) * time.Second
			snapshot.hasRetryAfter = true
		} else if when, err := http.ParseTime(raw); err == nil {
			snapshot.retryAfter = time.Until(when)
			snapshot.hasRetryAfter = true
		}
	}

	return snapshot
}

func readErrorBody(body io.Reader) string {
	data, err := io.ReadAll(io.LimitReader(body, 2048))
	if err != nil {
		return ""
	}
	message := strings.TrimSpace(string(data))
	if message == "" {
		return "empty response body"
	}
	return message
}
