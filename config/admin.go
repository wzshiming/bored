package config

// Admin is what the runtime serves to other programs: its REST API and its metrics, each where it listens. Both at one
// address, written alike, are served there together, as one port or one unix socket.
type Admin struct {
	// API is where the REST API is served, below /apis/.
	API API `yaml:"api,omitempty" json:"api,omitempty,omitzero"`
	// Metrics is where the metrics are served, in the Prometheus format, at /metrics. The token of the API is not asked for
	// them.
	Metrics Endpoint `yaml:"metrics,omitempty" json:"metrics,omitempty,omitzero"`
}
