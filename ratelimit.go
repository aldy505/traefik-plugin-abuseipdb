package abuseipdb

import (
	"sync"
	"time"
)

// rateLimiter enforces a local daily quota for API calls and learns the
// authoritative quota state from AbuseIPDB response headers.
type rateLimiter struct {
	mu        sync.Mutex
	limit     int
	remaining int
	resetAt   time.Time
	exhausted bool
}

func newRateLimiter(limit int, now time.Time) *rateLimiter {
	return &rateLimiter{
		limit:     limit,
		remaining: limit,
		resetAt:   nextMidnightUTC(now),
	}
}

// allow consumes one request from the quota. The second return value reports
// the transition into exhaustion, so callers can log it once.
func (l *rateLimiter) allow(now time.Time) (bool, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.resetLocked(now)
	if l.remaining <= 0 {
		if l.exhausted {
			return false, false
		}
		l.exhausted = true
		return false, true
	}

	l.remaining--
	return true, false
}

func (l *rateLimiter) resetLocked(now time.Time) {
	if now.Before(l.resetAt) {
		return
	}
	l.remaining = l.limit
	l.resetAt = nextMidnightUTC(now)
	l.exhausted = false
}

func (l *rateLimiter) observe(snapshot *rateLimitSnapshot, now time.Time) {
	if snapshot == nil {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	// Header values are authoritative, but never increase the local budget:
	// the configured limit is a safety cap.
	if snapshot.hasRemaining {
		remaining := snapshot.remaining
		if remaining < 0 {
			remaining = 0
		}
		if remaining < l.remaining {
			l.remaining = remaining
		}
	}
	if snapshot.hasLimit && snapshot.limit > 0 && snapshot.limit < l.limit {
		l.limit = snapshot.limit
		if l.remaining > l.limit {
			l.remaining = l.limit
		}
	}
	if snapshot.hasReset && snapshot.reset.After(now) {
		l.resetAt = snapshot.reset
	}
	if l.remaining > 0 {
		l.exhausted = false
	}
}

func (l *rateLimiter) markExhausted(snapshot *rateLimitSnapshot, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.remaining = 0
	l.exhausted = true

	if snapshot != nil {
		if snapshot.hasRetryAfter && snapshot.retryAfter > 0 {
			l.resetAt = now.Add(snapshot.retryAfter)
			return
		}
		if snapshot.hasReset && snapshot.reset.After(now) {
			l.resetAt = snapshot.reset
		}
	}
}

func nextMidnightUTC(now time.Time) time.Time {
	year, month, day := now.UTC().Date()
	return time.Date(year, month, day+1, 0, 0, 0, 0, time.UTC)
}
