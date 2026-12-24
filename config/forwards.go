package config

// Forward is a port that leads to one target.
type Forward struct {
	// Name is what the status, the metrics and the log call it; no proxy has the same.
	Name string `yaml:"name" json:"name"`
	// Enabled runs the forward; unset is true.
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Listen is where the clients connect to, see Address.
	Listen Address `yaml:"listen" json:"listen"`
	// ListenWay, unless empty, names the way of ways that Listen is at the far end of: the first of its hops listens in
	// place of this machine, reached through those after it, and hands the clients back. It may be the way they go out by.
	// Its routes and its dns are of what is dialled, and do nothing here.
	ListenWay string `yaml:"listen_way,omitempty" json:"listen_way,omitempty"`
	// Forward is the target every connection is dialled to, from where the way ends.
	Forward Address `yaml:"forward" json:"forward"`
	// ForwardWay names the way of ways the target is dialled by; empty dials it from this machine. Unlike a proxy, a forward
	// goes by its way whatever no_proxy says.
	ForwardWay string `yaml:"forward_way,omitempty" json:"forward_way,omitempty"`
}

// ItemName is the name of f.
func (f Forward) ItemName() string { return f.Name }

// IsEnabled reports whether the forward runs, as it does unless it is turned off.
func (f Forward) IsEnabled() bool { return isOn(f.Enabled) }
