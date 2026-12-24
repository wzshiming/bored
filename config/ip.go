package config

// IP is the IP families the traffic TUN and TPROXY capture uses, as when the way or the network has no IPv6; at most
// one is off.
type IP struct {
	// IPv4, turned off, keeps IPv4 out, so that clients connect over IPv6 alone: the DNS replies come without IPv4
	// addresses (A queries get no records, A records and ipv4hint leave other replies), and the captured
	// connections and datagrams to IPv4 addresses, but those to port 53, are refused at once.
	IPv4 Switch `yaml:"ipv4,omitempty" json:"ipv4,omitempty,omitzero"`
	// IPv6, turned off, keeps IPv6 out, so that clients connect over IPv4 alone: the DNS replies come without IPv6
	// addresses (AAAA queries get no records, AAAA records and ipv6hint leave other replies), and the
	// captured connections and datagrams to IPv6 addresses, but those to port 53, are refused at once.
	IPv6 Switch `yaml:"ipv6,omitempty" json:"ipv6,omitempty,omitzero"`
}
