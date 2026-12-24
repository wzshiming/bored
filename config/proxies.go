package config

// Proxy is a proxy: it serves its protocols on one port, and dials what its clients ask for by its way.
type Proxy struct {
	// Name is what the status, the metrics and the log call it; no forward has the same.
	Name string `yaml:"name" json:"name"`
	// Enabled runs the proxy; unset is true.
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Listen is where the clients connect to, see Address.
	Listen Address `yaml:"listen" json:"listen"`
	// ListenWay, unless empty, names the way of ways that Listen is at the far end of: the first of its hops listens in
	// place of this machine, reached through those after it, and hands the clients back. It may be the way they go out by.
	// Its routes and its dns are of what is dialled, and do nothing here.
	ListenWay string `yaml:"listen_way,omitempty" json:"listen_way,omitempty"`
	// Protocols are those it serves; empty means DefaultProtocols, and Shadowsocks too once Cipher is set.
	Protocols []Protocol `yaml:"protocols,omitempty" json:"protocols,omitempty"`
	// Username, Password and Cipher, which is that of Shadowsocks, are asked of the clients of each protocol that has
	// none of its own; without them the clients need none.
	Username string `yaml:"username,omitempty" json:"username,omitempty"`
	Password string `yaml:"password,omitempty" json:"password,omitempty"`
	Cipher   string `yaml:"cipher,omitempty" json:"cipher,omitempty"`
	// ForwardWay names the way of ways its connections go out by; empty dials them from this machine.
	ForwardWay string `yaml:"forward_way,omitempty" json:"forward_way,omitempty"`
}

// ItemName is the name of p.
func (p Proxy) ItemName() string { return p.Name }

// IsEnabled reports whether the proxy runs, as it does unless it is turned off.
func (p Proxy) IsEnabled() bool { return isOn(p.Enabled) }

// Protocol is a protocol a Proxy serves, perhaps with credentials of its own.
type Protocol struct {
	Type     string `yaml:"type" json:"type"`
	Username string `yaml:"username,omitempty" json:"username,omitempty"`
	Password string `yaml:"password,omitempty" json:"password,omitempty"`
	Cipher   string `yaml:"cipher,omitempty" json:"cipher,omitempty"`
}

// Protocol types.
const (
	ProtocolHTTP        = "http"
	ProtocolSOCKS5      = "socks5"
	ProtocolSOCKS4      = "socks4"
	ProtocolSSH         = "ssh"
	ProtocolShadowsocks = "ss"
)

// DefaultProtocols are served when Protocols is empty, and Shadowsocks too once Cipher is set.
var DefaultProtocols = []string{ProtocolHTTP, ProtocolSOCKS5, ProtocolSOCKS4, ProtocolSSH}
