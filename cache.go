package abuseipdb

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const cacheFileVersion = 1

type cacheEntry struct {
	Score     int   `json:"score"`
	ExpiresAt int64 `json:"expiresAt"`
}

type cacheSnapshot struct {
	Version int                   `json:"version"`
	Entries map[string]cacheEntry `json:"entries"`
}

// ttlCache is a bounded, concurrency-safe cache of abuse scores.
// Expired entries are retained until eviction so that they can be used as a
// stale fallback while the API is unavailable or the daily quota is exhausted.
type ttlCache struct {
	mu       sync.Mutex
	entries  map[string]cacheEntry
	ttl      time.Duration
	capacity int
	file     string

	errMu      sync.Mutex
	lastErrLog time.Time
}

func newTTLCache(ttl time.Duration, capacity int, file string) *ttlCache {
	cache := &ttlCache{
		entries:  make(map[string]cacheEntry),
		ttl:      ttl,
		capacity: capacity,
		file:     file,
	}
	if file != "" {
		cache.load()
	}
	return cache
}

// get returns the entry and whether it is still fresh. The entry is returned
// even when expired, as long as it is still present.
func (c *ttlCache) get(key string, now time.Time) (cacheEntry, bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	entry, ok := c.entries[key]
	if !ok {
		return cacheEntry{}, false, false
	}
	return entry, now.UnixNano() < entry.ExpiresAt, true
}

func (c *ttlCache) put(key string, score int, now time.Time) {
	c.mu.Lock()
	if len(c.entries) >= c.capacity {
		c.evictLocked(now)
	}
	c.entries[key] = cacheEntry{
		Score:     score,
		ExpiresAt: now.Add(c.ttl).UnixNano(),
	}
	c.mu.Unlock()

	c.save()
}

func (c *ttlCache) evictLocked(now time.Time) {
	for key, entry := range c.entries {
		if now.UnixNano() >= entry.ExpiresAt {
			delete(c.entries, key)
		}
	}
	for key := range c.entries {
		if len(c.entries) < c.capacity {
			return
		}
		delete(c.entries, key)
	}
}

func (c *ttlCache) load() {
	data, err := os.ReadFile(c.file)
	if err != nil {
		if !os.IsNotExist(err) {
			logf("cache: cannot read %s: %v", c.file, err)
		}
		return
	}

	var snapshot cacheSnapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		logf("cache: ignoring malformed %s: %v", c.file, err)
		return
	}
	if snapshot.Version != cacheFileVersion {
		logf("cache: ignoring %s with unsupported version %d", c.file, snapshot.Version)
		return
	}

	now := time.Now().UnixNano()
	loaded := 0
	c.mu.Lock()
	for key, entry := range snapshot.Entries {
		if entry.ExpiresAt <= now || entry.Score < 0 || entry.Score > 100 {
			continue
		}
		c.entries[key] = entry
		loaded++
	}
	c.mu.Unlock()

	if loaded > 0 {
		logf("cache: restored %d entries from %s", loaded, c.file)
	}
}

func (c *ttlCache) save() {
	if c.file == "" {
		return
	}

	now := time.Now().UnixNano()
	snapshot := cacheSnapshot{
		Version: cacheFileVersion,
		Entries: make(map[string]cacheEntry, len(c.entries)),
	}

	c.mu.Lock()
	for key, entry := range c.entries {
		if entry.ExpiresAt > now {
			snapshot.Entries[key] = entry
		}
	}
	c.mu.Unlock()

	data, err := json.Marshal(snapshot)
	if err != nil {
		c.logSaveError(fmt.Errorf("encode: %w", err))
		return
	}

	dir := filepath.Dir(c.file)
	if dir != "." && dir != "" {
		if mkErr := os.MkdirAll(dir, 0o755); mkErr != nil {
			c.logSaveError(mkErr)
			return
		}
	}

	tmp, err := os.CreateTemp(dir, ".abuseipdb-cache-*")
	if err != nil {
		c.logSaveError(err)
		return
	}
	tmpName := tmp.Name()

	defer func() {
		_ = os.Remove(tmpName)
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		c.logSaveError(err)
		return
	}
	if err := tmp.Close(); err != nil {
		c.logSaveError(err)
		return
	}
	if err := os.Rename(tmpName, c.file); err != nil {
		c.logSaveError(err)
	}
}

func (c *ttlCache) logSaveError(err error) {
	c.errMu.Lock()
	defer c.errMu.Unlock()

	if time.Since(c.lastErrLog) < 5*time.Minute {
		return
	}
	c.lastErrLog = time.Now()
	logf("cache: cannot persist to %s: %v", c.file, err)
}
