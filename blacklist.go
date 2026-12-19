package abuseipdb

import (
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

var errBlacklistUnavailable = errors.New("abuseipdb: blacklist file is unavailable")

// blacklistStore reads a newline-separated list of IP addresses and reloads it
// when the file changes. The file is checked at most once per interval; a zero
// interval checks on every request.
type blacklistStore struct {
	mu       sync.RWMutex
	entries  map[string]struct{}
	loaded   bool
	path     string
	interval time.Duration

	checkMu   sync.Mutex
	lastCheck time.Time
	lastMod   time.Time
	lastSize  int64
	lastErr   string
}

func (b *blacklistStore) contains(ip net.IP, now time.Time) (bool, error) {
	b.refresh(now)

	b.mu.RLock()
	defer b.mu.RUnlock()

	if !b.loaded {
		return false, errBlacklistUnavailable
	}
	_, ok := b.entries[ipKey(ip)]
	return ok, nil
}

func (b *blacklistStore) refresh(now time.Time) {
	b.checkMu.Lock()
	defer b.checkMu.Unlock()

	if b.loaded && now.Sub(b.lastCheck) < b.interval {
		return
	}
	b.lastCheck = now

	info, err := os.Stat(b.path)
	if err != nil {
		b.reportError(err)
		return
	}

	b.mu.RLock()
	unchanged := b.loaded && info.Size() == b.lastSize && info.ModTime().Equal(b.lastMod)
	b.mu.RUnlock()
	if unchanged {
		return
	}

	data, err := os.ReadFile(b.path)
	if err != nil {
		b.reportError(err)
		return
	}

	entries, err := parseBlacklist(data)
	if err != nil {
		b.reportError(err)
		return
	}

	b.mu.Lock()
	b.entries = entries
	b.loaded = true
	b.lastMod = info.ModTime()
	b.lastSize = info.Size()
	b.mu.Unlock()

	if b.lastErr != "" {
		b.lastErr = ""
		logf("blacklist: recovered, loaded %d addresses from %s", len(entries), b.path)
		return
	}
	logf("blacklist: loaded %d addresses from %s", len(entries), b.path)
}

func (b *blacklistStore) reportError(err error) {
	message := err.Error()
	if message == b.lastErr {
		return
	}
	b.lastErr = message
	logf("blacklist: %v", err)
}

func parseBlacklist(data []byte) (map[string]struct{}, error) {
	entries := make(map[string]struct{})
	content := strings.TrimSpace(string(data))
	if content == "" {
		return entries, nil
	}

	invalid := 0
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ip := net.ParseIP(line)
		if ip == nil {
			invalid++
			continue
		}
		entries[ipKey(ip)] = struct{}{}
	}

	if len(entries) == 0 && invalid > 0 {
		return nil, errors.New("blacklist: no valid IP addresses in file")
	}
	return entries, nil
}
