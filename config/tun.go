package config

// TUN is the section tun of the configuration. The TUN is a network interface that captures the traffic of this
// machine the system routes into it, which it needs administrator privileges for; every empty field keeps its default.
// The rules decide what the TUN captures: the TUN takes the routes of the destinations a rule may capture or reject,
// less those a rule before it lets through whatever the traffic to them is, as "pass->@reserved" does, of the families
// of Addresses; the rules then decide in the runtime each flow the routes take, by what else they match: its network,
// ports, sources, protocol and domain.
type TUN struct {
	// Enabled runs the TUN.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// ForwardWay names the way of ways the captured traffic goes out by; empty sends it from this machine.
	ForwardWay string `yaml:"forward_way,omitempty" json:"forward_way,omitempty"`
	// Name names the interface: jumpway0 and up on Linux, the JumpWay adapter on Windows, by default; macOS ignores it
	// and picks a utunN.
	Name string `yaml:"name,omitempty" json:"name,omitempty"`
	// Addresses are the device's own addresses with their subnets, at most one per family; empty means 198.18.0.1/30
	// and fd00:6a77:7761::1/64.
	Addresses []string `yaml:"addresses,omitempty" json:"addresses,omitempty"`
	// MTU is the device's MTU, 1280 to 65535; 0 means 9000.
	MTU uint32 `yaml:"mtu,omitempty" json:"mtu,omitempty"`
	// Rules decide, in their order, what the TUN captures, in the syntax of the TPROXY rules: the first rule that
	// matches decides whether a flow is captured, let through or refused, and the flows no rule matches are let
	// through. Empty means the default ones, those of Default.
	Rules []string `yaml:"rules,omitempty" json:"rules,omitempty"`
	// Sets are sets of IPs and CIDRs the Rules match by name.
	Sets []NetworkSet `yaml:"sets,omitempty" json:"sets,omitempty"`
	// StrictRoutes, on Linux, takes the routes of the rules even where a route of the main table narrower than a
	// default, such as a LAN's or a VPN's, would keep them.
	StrictRoutes bool `yaml:"strict_routes,omitempty" json:"strict_routes,omitempty"`
	// Stack chooses what terminates the captured flows: system, the system's TCP, through a listener on the TUN's
	// address, with UDP handed over directly, and ICMP and what of UDP needs it in gVisor; mixed, the system's TCP with
	// UDP and ICMP in gVisor; or gvisor, a gVisor netstack for TCP, UDP and ICMP. system and mixed need an address with
	// a peer; empty means system, or gvisor when no address has a peer.
	Stack string `yaml:"stack,omitempty" json:"stack,omitempty"`
	// DNS names the resolver of dns.resolvers the TUN answers the queries it captures by; empty means dns.default. The
	// queries of one with neither a way nor direct go through ForwardWay.
	DNS string `yaml:"dns,omitempty" json:"dns,omitempty"`
}

// TUN stacks.
const (
	StackSystem = "system"
	StackMixed  = "mixed"
	StackGVisor = "gvisor"
)
