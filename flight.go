package abuseipdb

import "sync"

// flightGroup deduplicates concurrent lookups for the same address so that a
// burst of requests for one client consumes at most one API call.
type flightGroup struct {
	mu    sync.Mutex
	calls map[string]*flight
}

type flight struct {
	done    chan struct{}
	outcome lookupOutcome
	err     error
}

func newFlightGroup() *flightGroup {
	return &flightGroup{calls: make(map[string]*flight)}
}

func (g *flightGroup) do(key string, fn func() (lookupOutcome, error)) (lookupOutcome, error) {
	g.mu.Lock()
	if existing, ok := g.calls[key]; ok {
		g.mu.Unlock()
		<-existing.done
		return existing.outcome, existing.err
	}

	current := &flight{done: make(chan struct{})}
	g.calls[key] = current
	g.mu.Unlock()

	current.outcome, current.err = fn()

	g.mu.Lock()
	delete(g.calls, key)
	g.mu.Unlock()

	close(current.done)
	return current.outcome, current.err
}
