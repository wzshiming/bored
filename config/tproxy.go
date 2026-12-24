package config

// TPROXY is the section tproxy of the configuration. TPROXY captures the traffic of this machine by the packet filter
// of the system, which it needs administrator privileges for; every empty field keeps its default.
type TPROXY struct {
	// Enabled runs the capture.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// ForwardWay names the way of ways the captured traffic goes out by; empty sends it from this machine.
	ForwardWay string `yaml:"forward_way,omitempty" json:"forward_way,omitempty"`
	// Backend is pf (macOS), iptables or nftables (Linux) or windivert (Windows); empty is the platform's.
	Backend string `yaml:"backend,omitempty" json:"backend,omitempty"`
	// Rules decide, in their order, what traffic is captured, in the rule syntax of github.com/wzshiming/tproxy:
	// [NAME=][pass:|capture:|reject:][tcp|udp|PROTOCOL][->DESTS][<-SOURCES], DESTS being IPs, CIDRs, domains and ports, and
	// sets after "@": those of Sets, @reserved, @local, @no_proxy, the IP and CIDR entries of no_proxy, @fake_ip, the ranges of
	// the fake addresses, @tun_addresses, those of the TUN while it runs, and @ip_off, the public
	// ones of the family ip turns off. A set that is empty matches nothing.
	// The first rule that matches decides; traffic no rule matches is let through. Empty means those of Default.
	Rules []string `yaml:"rules,omitempty" json:"rules,omitempty"`
	// Sets are sets of IPs and CIDRs the Rules match by name.
	Sets []NetworkSet `yaml:"sets,omitempty" json:"sets,omitempty"`
	// DNS names the resolver TPROXY answers the queries it captures by, as tun.dns does for the TUN.
	DNS string `yaml:"dns,omitempty" json:"dns,omitempty"`
}

// TPROXY backends.
const (
	BackendPF        = "pf"
	BackendIPTables  = "iptables"
	BackendNFTables  = "nftables"
	BackendWinDivert = "windivert"
)
