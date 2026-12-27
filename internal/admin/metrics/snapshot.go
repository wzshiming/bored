package metrics

import (
	"sort"
	"sync/atomic"
	"time"
)

// snapshotConnections are the connections of live, copies of those of one rule, ordered by ID.
func snapshotConnections(live []liveConn) []Connection {
	connections := make([]Connection, 0, len(live))
	for _, entry := range live {
		connection := Connection{
			ID:      entry.id,
			Network: entry.network,
			Client:  entry.client,
			Target:  entry.target,
			Host:    entry.host,
			Via:     entry.via,
			Path:    append([]PathHop{}, entry.path...),
			Started: entry.started.UTC().Format(time.RFC3339Nano),
			Stats:   entry.count.stats(),
		}
		if entry.route != nil {
			route := *entry.route
			connection.Route = &route
		}
		if entry.process.PID != 0 {
			process := entry.process
			connection.Process = &process
		}
		connections = append(connections, connection)
	}
	sort.Slice(connections, func(left, right int) bool { return connections[left].ID < connections[right].ID })
	return connections
}

// counterSnapshot is what a counter holds at one moment, its times not yet formatted.
type counterSnapshot struct {
	stats      Stats
	lastDial   int64
	lastActive int64
	lastUp     int64
	lastDown   int64
	latencySum int64
}

// stats is what c holds now, with its times formatted.
func (c *counter) stats() Stats {
	snapshot := c.snapshot()
	return snapshot.finish(&c.formatted)
}

// snapshot reads c under its lock, so that a dial is seen whole.
func (c *counter) snapshot() counterSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return counterSnapshot{
		stats: Stats{
			Up:           c.up.Load(),
			Down:         c.down.Load(),
			RateUp:       c.rateUp.Load(),
			RateDown:     c.rateDown.Load(),
			PeakRateUp:   c.peakUp.Load(),
			PeakRateDown: c.peakDown.Load(),
			Active:       c.active.Load(),
			Total:        c.total.Load(),
			Dials:        c.dials.Load(),
			DialFailures: c.dialFailures.Load(),
			LatencyMs:    float64(c.lastLatency.Load()) / float64(time.Millisecond),
		},
		lastDial:   c.lastDial.Load(),
		lastActive: c.lastActive.Load(),
		lastUp:     c.lastUp.Load(),
		lastDown:   c.lastDown.Load(),
		latencySum: c.latencySum.Load(),
	}
}

// finish is the statistics of c, its times formatted with formatted, the cache of their counter.
func (c *counterSnapshot) finish(formatted *timestamps) Stats {
	stats := c.stats
	if successes := stats.Dials - stats.DialFailures; successes > 0 {
		stats.AvgLatencyMs = float64(c.latencySum) / float64(successes) / float64(time.Millisecond)
	}
	stats.LastActive = format(&formatted.lastActive, c.lastActive)
	stats.LastUp = format(&formatted.lastUp, c.lastUp)
	stats.LastDown = format(&formatted.lastDown, c.lastDown)
	return stats
}

// timestamps are a counter's times as last formatted: the times of an idle counter do not change, so
// the listings that follow need not format them again.
type timestamps struct {
	lastActive, lastUp, lastDown atomic.Pointer[timestamp]
}

type timestamp struct {
	at   int64
	text string
}

// format is at, Unix nanoseconds, as RFC 3339 text in UTC, or empty for zero; cache holds the last one.
func format(cache *atomic.Pointer[timestamp], at int64) string {
	if at == 0 {
		return ""
	}
	if last := cache.Load(); last != nil && last.at == at {
		return last.text
	}
	text := time.Unix(0, at).UTC().Format(time.RFC3339Nano)
	cache.Store(&timestamp{at: at, text: text})
	return text
}
