package metrics

import "github.com/wzshiming/bored/internal/lib/process/sockowner"

// Stats is the traffic and dial statistics of a connection.
type Stats struct {
	Up           int64   `json:"up"`
	Down         int64   `json:"down"`
	RateUp       int64   `json:"rate_up"`
	RateDown     int64   `json:"rate_down"`
	PeakRateUp   int64   `json:"peak_rate_up"`
	PeakRateDown int64   `json:"peak_rate_down"`
	Active       int64   `json:"active"`
	Total        int64   `json:"total"`
	Dials        int64   `json:"dials"`
	DialFailures int64   `json:"dial_failures"`
	LatencyMs    float64 `json:"latency_ms"`
	AvgLatencyMs float64 `json:"avg_latency_ms"`
	LastActive   string  `json:"last_active,omitempty"`
	LastUp       string  `json:"last_up,omitempty"`
	LastDown     string  `json:"last_down,omitempty"`
}

// Process is the process of this machine a connection comes from.
type Process = sockowner.Process

// Connection is a live connection or UDP session of a rule.
type Connection struct {
	ID uint64 `json:"id"`
	// Network is the transport the connection was dialed over, through the way or directly: tcp or udp.
	Network string   `json:"network"`
	Client  string   `json:"client,omitempty"`
	Process *Process `json:"process,omitempty"`
	Target  string   `json:"target"`
	// Host is the name a DNS reply through the TUN answered with Target's IP before the connection opened.
	Host string    `json:"host,omitempty"`
	Via  string    `json:"via"`
	Path []PathHop `json:"path"`
	// Route is the path of the routes of its rule's way it took, see SetRoute; absent where the way
	// does not fork.
	Route   *string `json:"route,omitempty"`
	Started string  `json:"started"`
	Stats   Stats   `json:"stats"`
}

// PathHop is one hop of a connection's actual route, from the hop it leaves from back to the one this machine dials;
// Dialed is false when a cached transport was reused and URL was inferred (or unknown).
type PathHop struct {
	Index  int    `json:"index"`
	URL    string `json:"url"`
	Dialed bool   `json:"dialed"`
}
