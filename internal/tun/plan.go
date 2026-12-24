package tun

import (
	"cmp"
	"encoding/json"
	"net/netip"
	"runtime"
	"slices"
	"sync/atomic"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"

	systun "github.com/wzshiming/tun"
)

// Plan is what a TUN takes: the device with its routes, and the rules that decide the flows the routes take. A change
// of the routes and the rules is made in the TUN that runs, by systun.Device.Reconfigure; the rest, which Fingerprint
// tells apart, takes effect when the TUN opens.
type Plan struct {
	key string
	// Device is the device to open and Stack what terminates its flows.
	Device systun.Config
	Stack  systun.Stack
	// Rules are the rules of the TUN and Sets the sets they name.
	Rules []rule.Rule
	Sets  rule.Sets
}

// PlanOf is the plan of a TUN of c in a configuration of facts. The routes are those of the rules, see
// systun.RuleRoutes: the destinations a rule may capture or reject, less those a rule before it lets through whatever
// the traffic to them is, of the families of the addresses, but the blocks no route reaches.
func PlanOf(c config.TUN, facts capture.Facts) Plan {
	set := facts.RuleSet(value.OrDefault(c.Rules, config.Default().TUN.Rules), value.NetworksOf(c.Sets))
	device := deviceOf(c)
	device.Routes = systun.RuleRoutes(device.Addresses, set.Rules, set.Sets).Prefixes()
	return Plan{key: set.Key, Device: device, Stack: stackOf(c), Rules: set.Rules, Sets: set.Sets}
}

// Key tells two plans of TUNs of the same Fingerprint apart.
func (p Plan) Key() string { return p.key }

// Decide are the rules of p and their sets.
func (p Plan) Decide() ([]rule.Rule, rule.Sets) { return p.Rules, p.Sets }

// Routes are the destinations the TUN routes.
func (p Plan) Routes() netset.Prefixes { return netset.PrefixesOf(p.Device.Routes...) }

// Fingerprint is the settings of c that a TUN cannot change while it runs: a change restarts it. The rules and the sets,
// are in the Plan, which the TUN takes in place.
func Fingerprint(c config.TUN) string {
	device := deviceOf(c)
	text, _ := json.Marshal(struct {
		Name         string
		Addresses    []netip.Prefix
		MTU          int
		StrictRoutes bool
		Stack        systun.Stack
	}{device.Name, device.Addresses, device.MTU, c.StrictRoutes, stackOf(c)})
	return string(text)
}

// HostAddresses are the TUN's own addresses, the default ones when c has none.
func HostAddresses(c config.TUN) []netip.Addr {
	var addresses []netip.Addr
	for _, prefix := range deviceOf(c).Addresses {
		addresses = append(addresses, prefix.Addr())
	}
	return addresses
}

// deviceOf is the device c describes without its routes, each unset field that of systun but the name and the MTU, the
// runtime's own.
func deviceOf(c config.TUN) systun.Config {
	device := systun.DefaultConfig()
	device.Name = cmp.Or(c.Name, deviceName())
	if addresses := value.Networks(c.Addresses); len(addresses) != 0 {
		device.Addresses = addresses
	}
	device.MTU = int(cmp.Or(c.MTU, config.Default().TUN.MTU))
	device.Linux.StrictRoutes = c.StrictRoutes
	return device
}

// stackOf is the stack c chooses, the default one when it chooses none, or gvisor when no address has the peer the
// default one needs.
func stackOf(c config.TUN) systun.Stack {
	if c.Stack == "" && !slices.ContainsFunc(deviceOf(c).Addresses, hasPeer) {
		return systun.StackGVisor
	}
	return systun.Stack(cmp.Or(c.Stack, config.Default().TUN.Stack))
}

// deviceName names the TUN interface: jumpway0 and up on Linux, the JumpWay adapter on Windows; macOS picks a utunN.
func deviceName() string {
	if runtime.GOOS == "windows" {
		return "JumpWay"
	}
	return "jumpway"
}

// LiveRoutes are the destinations the TUN captures, which the sockets of the runtime are kept out of, following the TUN
// as a reload changes its routes in place. The zero value has none.
type LiveRoutes struct {
	routes atomic.Pointer[netset.Prefixes]
}

// Load returns the routes, none before the first Store.
func (r *LiveRoutes) Load() netset.Prefixes {
	if routes := r.routes.Load(); routes != nil {
		return *routes
	}
	return netset.Prefixes{}
}

// Store has routes be the routes, those of the plan the TUN holds, or none without a TUN.
func (r *LiveRoutes) Store(routes netset.Prefixes) { r.routes.Store(&routes) }

// Add adds routes, those of a plan the TUN is yet to take: until it holds them, the sockets are kept out of both the
// old and the new ones.
func (r *LiveRoutes) Add(routes netset.Prefixes) { r.Store(r.Load().Union(routes)) }
