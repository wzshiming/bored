package config

// Endpoint is where the runtime serves HTTP: it does once Listen is set, unless Enabled turns it off.
type Endpoint struct {
	// Enabled, once false, serves nothing and keeps the rest; unset, it serves once Listen is set.
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Listen is the address it is served at, a host:port.
	Listen Address `yaml:"listen,omitempty" json:"listen,omitempty"`
}

// IsEnabled reports whether it serves: Listen is set, and Enabled does not turn it off.
func (e Endpoint) IsEnabled() bool { return isOn(e.Enabled) && e.Listen != "" }
