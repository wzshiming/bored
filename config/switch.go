package config

// Switch turns something of the configuration on or off.
//
// Everything that can be is turned so by a key enabled, never by one that tells the opposite. Unset, the proxies, the
// forwards, geoip and the IP families are on, and so are the metrics and the API once they have an address to listen on:
// enabled false then keeps their settings while they are off. The TUN and TPROXY, which take the traffic of the whole
// machine, the fake addresses and the servers of the SSH config are off unless enabled is true.
type Switch struct {
	// Enabled is true or false; unset keeps the default.
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

// IsEnabled reports whether s is on, as it is unless it is turned off.
func (s Switch) IsEnabled() bool { return isOn(s.Enabled) }

// isOn is enabled, true when it is unset.
func isOn(enabled *bool) bool { return enabled == nil || *enabled }
