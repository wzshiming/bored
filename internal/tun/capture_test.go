package tun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns/hosts"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/capture/capturetest"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/netflow/handler/dns"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"

	systun "github.com/wzshiming/tun"
)

// ttWait bounds every wait for something that must happen.
const ttWait = 5 * time.Second

// ttTUN is a TUN that runs on a fake device, with what it called back.
type ttTUN struct {
	*Capture
	// served are the options it was served with.
	served  capture.Options
	changed atomic.Int32
	stop    func()
}

// ttServe serves a TUN of options on a fake device until the test ends, or stop is called, and waits for it to be up.
// flows are how it carries its flows, whose dialers are those of this machine.
// The device is served with the gVisor stack whatever the plan's: the others hand TCP to the system's stack
// through the device's address, which a fake device has none of.
func ttServe(test *testing.T, options Options, flows ...capture.Flows) *ttTUN {
	test.Helper()
	tun := &ttTUN{}
	up := make(chan string, 1)
	options.Carry = ttCarry(flows...)
	options.Changed = func() { tun.changed.Add(1) }
	options.Up = func(on string) { up <- on }
	if options.Open == nil {
		options.Open = (&capturetest.TUNOpener{}).Open
	}
	options.Serve = func(ctx context.Context, opts capture.Options) error {
		tun.served = opts
		opts.Stack = systun.StackGVisor
		return capture.Serve(ctx, opts)
	}
	tun.Capture = New(options)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tun.Serve(ctx) }()
	tun.stop = sync.OnceFunc(func() {
		cancel()
		<-done
	})
	test.Cleanup(tun.stop)
	select {
	case on := <-up:
		if on != capturetest.Interface {
			test.Fatalf("the TUN is up on %q, want %q", on, capturetest.Interface)
		}
	case <-time.After(ttWait):
		test.Fatal("the TUN did not come up")
	}
	return tun
}

// ttCarry carries the flows as the first of flows, if any, tells, from this machine.
func ttCarry(flows ...capture.Flows) func(context.Context) (capture.Flows, error) {
	return func(context.Context) (capture.Flows, error) {
		carried := capture.Flows{}
		if len(flows) != 0 {
			carried = flows[0]
		}
		if carried.Dialer == nil {
			carried.Dialer = &net.Dialer{}
		}
		carried.Direct, carried.DirectUDP = &net.Dialer{}, &net.ListenConfig{}
		return carried, nil
	}
}

// apply has tun take plan, its flows carried as before.
func (tun *ttTUN) apply(plan Plan) (bool, error) {
	return tun.Apply(context.Background(), capture.Next[Plan]{Plan: plan})
}

func TestTUNServesTheConfiguredStack(test *testing.T) {
	for _, scenario := range []struct {
		name, stack string
		addresses   []string
		want        systun.Stack
	}{
		{name: "default", want: systun.StackSystem},
		{name: "default with a peer in one family", addresses: []string{"10.0.0.1/32", "fd00::1/126"}, want: systun.StackSystem},
		{name: "default without a peer", addresses: []string{"10.0.0.1/31", "fd00::1/128"}, want: systun.StackGVisor},
		{name: "gvisor", stack: config.StackGVisor, want: systun.StackGVisor},
		{name: "system", stack: config.StackSystem, want: systun.StackSystem},
		{name: "mixed", stack: config.StackMixed, want: systun.StackMixed},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			tun := ttServe(test, Options{Plan: PlanOf(config.TUN{Stack: scenario.stack, Addresses: scenario.addresses}, capture.Facts{})})
			if tun.served.Stack != scenario.want {
				test.Fatalf("served the TUN with stack %q, want %q", tun.served.Stack, scenario.want)
			}
		})
	}
}

// TestTUNOpensItsPlan opens the device with the settings, and serves it by the rules, of the plan.
func TestTUNOpensItsPlan(test *testing.T) {
	plan := PlanOf(config.TUN{
		Name: "tt-tun", Addresses: []string{"100.64.9.1/30"}, MTU: 1400, StrictRoutes: true,
		Rules: []string{"pass->@overlay", "pass->@office,@no_proxy", "reject:quic", "tcp", "udp"},
		Sets:  slices.Concat(overlays, []config.NetworkSet{{Name: "office", Networks: []string{"203.0.113.0/24", "192.0.2.9"}}}),
	}, capture.Facts{NoProxy: []string{"10.0.0.0/8"}})
	configured := []netip.Prefix{netip.MustParsePrefix("100.64.9.1/30")}
	want := systun.Config{
		Name: "tt-tun", Addresses: configured, MTU: 1400,
		Routes: systun.DefaultRoutes(configured).Difference(parsePrefixes("100.64.0.0/10", "10.0.0.0/8")).Prefixes(),
		Linux:  systun.LinuxConfig{StrictRoutes: true},
	}
	opener := &capturetest.TUNOpener{}
	tun := ttServe(test, Options{Plan: plan, Open: opener.Open})
	if got := opener.Request(0); !reflect.DeepEqual(got, want) {
		test.Fatalf("opened TUN with %+v, want %+v", got, want)
	}
	if !reflect.DeepEqual(tun.served.Rules, plan.Rules) || !reflect.DeepEqual(tun.served.Sets, plan.Sets) || tun.served.Direct == nil {
		test.Fatalf("served the TUN with rules %v, sets %v and direct %v, want those of the plan", tun.served.Rules, tun.served.Sets, tun.served.Direct)
	}
	tun.stop()
	if !opener.Device(0).Closed() || tun.changed.Load() != 2 {
		test.Fatalf("stopped: device closed %v, told changed %d times; want it closed, and told as it came up and as it stopped", opener.Device(0).Closed(), tun.changed.Load())
	}
}

func TestTUNTakesTheSettingsOfItsFlows(test *testing.T) {
	servers := []dns.Upstream{{Network: "tcp", Address: "192.0.2.53:53"}}
	source := func() hosts.Source { return nil }
	through := bridge.DialFunc(func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("tt") })
	for _, scenario := range []struct {
		name  string
		flows capture.Flows
		check func(opts capture.Options) bool
	}{
		{name: "absent", check: func(opts capture.Options) bool {
			return opts.DNS.Servers == nil && opts.DNS.Dialer == nil && opts.DNS.ListenConfig == nil && opts.DNS.Hosts == nil &&
				!opts.NoIPv4 && !opts.NoIPv6 && opts.UDPIdle == 0 && opts.FakeIP.Pool == nil
		}},
		{name: "udp idle", flows: capture.Flows{UDPIdle: time.Minute}, check: func(opts capture.Options) bool {
			return opts.UDPIdle == time.Minute
		}},
		{name: "no IPv4", flows: capture.Flows{IP: config.IP{IPv4: config.Switch{Enabled: new(false)}}}, check: func(opts capture.Options) bool {
			return opts.NoIPv4 && !opts.NoIPv6
		}},
		{name: "no IPv6", flows: capture.Flows{IP: config.IP{IPv6: config.Switch{Enabled: new(false)}}}, check: func(opts capture.Options) bool {
			return !opts.NoIPv4 && opts.NoIPv6
		}},
		{
			name: "answers by a way", flows: capture.Flows{Answers: &capture.Answers{Servers: servers, Idle: 7 * time.Second, Hosts: source, Dialer: through, ListenConfig: &net.ListenConfig{}}},
			check: func(opts capture.Options) bool {
				_, ok := opts.DNS.Dialer.(bridge.DialFunc)
				return ok && opts.DNS.ListenConfig != nil && opts.DNS.Hosts != nil && slices.Equal(opts.DNS.Servers, servers) && opts.DNS.Idle == 7*time.Second
			},
		},
		{
			name: "answers from this machine", flows: capture.Flows{Answers: &capture.Answers{Servers: servers, Direct: true}},
			check: func(opts capture.Options) bool {
				return opts.DNS.Dialer == opts.DNS.DirectDialer && opts.DNS.ListenConfig == opts.DNS.DirectListenConfig
			},
		},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			opts := ttServe(test, Options{Plan: PlanOf(config.TUN{}, capture.Facts{})}, scenario.flows).served
			// The servers the rules let through are asked directly, off the TUN.
			if opts.DNS.Direct == nil || opts.DNS.DirectDialer == nil || opts.DNS.DirectListenConfig == nil {
				test.Fatalf("served with DNS %+v, want the servers the rules let through asked directly", opts.DNS)
			}
			if !scenario.check(opts) {
				test.Fatalf("served with %+v", opts)
			}
		})
	}
}

// TestDNSDirectFollowsTheTCPRules has the servers the rules let through, of its own too, asked from this machine, as an
// update changes the rules.
func TestDNSDirectFollowsTheTCPRules(test *testing.T) {
	tun := ttServe(test, Options{
		Plan:        PlanOf(config.TUN{Rules: []string{"udp->53", "tcp->53", "pass->@reserved", "tcp", "udp"}}, capture.Facts{}),
		Reconfigure: (&capturetest.Reconfigurer{}).Reconfigure,
	})
	check := func(when string, want map[string]bool) {
		test.Helper()
		for server, want := range want {
			if got := tun.served.DNS.Direct(netip.MustParseAddrPort(server)); got != want {
				test.Errorf("%s: direct(%s) = %v, want %v", when, server, got, want)
			}
		}
	}
	check("own rules", map[string]bool{"192.168.1.1:53": true, "8.8.8.8:53": false})
	if ok, err := tun.apply(PlanOf(config.TUN{Rules: []string{"pass->8.8.8.8", "tcp", "udp"}}, capture.Facts{})); !ok || err != nil {
		test.Fatalf("Apply = %v, %v", ok, err)
	}
	check("updated", map[string]bool{"192.168.1.1:53": false, "8.8.8.8:53": true})
}

func TestTUNServesFakeIP(test *testing.T) {
	defaults := []netip.Prefix{netip.MustParsePrefix("198.19.0.0/16"), netip.MustParsePrefix("fd00:6a77:7761:1::/64")}
	for _, scenario := range []struct {
		name   string
		ranges []netip.Prefix
	}{
		{name: "off"},
		{name: "default ranges", ranges: defaults},
		{name: "own range", ranges: []netip.Prefix{netip.MustParsePrefix("10.200.0.0/16")}},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			// Rules of its own capture the fake addresses as they name them, as the defaults do.
			own := config.TUN{Rules: []string{"->@fake_ip", "tcp", "udp"}}
			facts := capture.Facts{FakeRanges: scenario.ranges}
			fake := &capture.FakePool{}
			fake.Configure(scenario.ranges, nil)
			tun := ttServe(test, Options{Plan: PlanOf(own, facts), Common: capture.Common{Fake: fake}})
			opts := tun.served
			if scenario.ranges == nil {
				if opts.FakeIP.Pool != nil || fake.Load() != nil {
					test.Fatalf("TUN served with the pool %p of fake addresses, want none", opts.FakeIP.Pool)
				}
				// Without fake addresses, the rule of fake_ip alone matches nothing and is left out.
				if want := testutil.Rules(test, "tcp", "udp"); !reflect.DeepEqual(opts.Rules, want) {
					test.Fatalf("TUN served with rules %v, want its own less the rule of fake_ip %v", opts.Rules, want)
				}
				return
			}
			pool := opts.FakeIP.Pool
			if pool == nil || !testutil.HoldsRanges(pool.Contains, scenario.ranges, defaults) {
				test.Fatalf("TUN served with other fake addresses than those of %v", scenario.ranges)
			}
			if opts.FakeIP.Rules == nil || opts.FakeIP.Rules() == nil || opts.FakeIP.Direct == nil || opts.FakeIP.DirectListenConfig == nil {
				test.Fatalf("TUN served with fake addresses %+v, want them decided by rules and let through directly", opts.FakeIP)
			}
			if fake.Load() != pool {
				test.Fatal("the dialers translate the fake addresses of another pool than the TUN's")
			}
			// The rule of fake_ip captures the fake addresses, which the TUN routes.
			if want := testutil.Rules(test, own.Rules...); !reflect.DeepEqual(opts.Rules, want) {
				test.Fatalf("TUN served with rules %v, want the fake addresses captured first, %v", opts.Rules, want)
			}
			explained := explain(test, PlanOf(own, facts))
			routes := netset.PrefixesOf(explained.Routes...)
			for _, network := range scenario.ranges {
				if !tun.options.Plan.Routes().Contains(network.Addr().Next()) || !routes.Contains(network.Addr().Next()) {
					test.Fatalf("the TUN routes %v, explained as %v, leave the fake addresses %v out", opts.Config.Routes, explained.Routes, network)
				}
			}
			// The flows to the fake addresses are decided by the domains of the rules alone.
			traffic := rule.Traffic{Network: "tcp", Dst: netip.AddrPortFrom(scenario.ranges[0].Addr().Next(), 443), Domain: "example.com"}
			if got, ok := opts.FakeIP.Rules().First(traffic); !ok || got.Action != rule.Capture {
				test.Fatalf("a flow to a fake address of example.com is decided %+v, %v, want captured", got, ok)
			}
			fake.Close()
			tun.stop()
			if fake.Load() != nil {
				test.Fatal("the dialers still translate the fake addresses of a TUN that stopped")
			}
		})
	}
}

func TestTUNTakesAPlanInPlace(test *testing.T) {
	opener, reconfigurer := &capturetest.TUNOpener{}, &capturetest.Reconfigurer{}
	tun := ttServe(test, Options{Plan: PlanOf(config.TUN{}, capture.Facts{}), Open: opener.Open, Reconfigure: reconfigurer.Reconfigure})
	apply := func(c config.TUN) (bool, error) { return tun.apply(PlanOf(c, capture.Facts{})) }
	changes := []config.TUN{
		{Rules: []string{"pass->11.0.0.0/8", "tcp", "udp"}},
		{Rules: []string{"pass->@office", "tcp", "udp"}, Sets: []config.NetworkSet{{Name: "office", Networks: []string{"12.0.0.0/8"}}}},
	}
	for index, change := range changes {
		if ok, err := apply(change); !ok || err != nil {
			test.Fatalf("Apply(%+v) = %v, %v; want it taken", change, ok, err)
		}
		want := PlanOf(change, capture.Facts{}).Device
		if calls := reconfigurer.Calls(); len(calls) != index+1 || !reflect.DeepEqual(calls[index], want) {
			test.Fatalf("Reconfigure got %+v, want %d calls, the last with %+v", calls, index+1, want)
		}
		if got := tun.changed.Load(); got != int32(index+2) {
			test.Fatalf("told of %d changes, want one as it came up and one per plan", got)
		}
	}
	// The same plan again changes nothing.
	if ok, err := apply(changes[1]); !ok || err != nil || len(reconfigurer.Calls()) != len(changes) {
		test.Fatalf("the same plan again = %v, %v after %d calls", ok, err, len(reconfigurer.Calls()))
	}
	reconfigurer.Err = errors.New("tt: refused")
	if ok, err := apply(config.TUN{Rules: []string{"tcp"}}); ok || !errors.Is(err, reconfigurer.Err) {
		test.Fatalf("a failed update = %v, %v; want its error", ok, err)
	}
	// It may have applied a part of the plan.
	if got := tun.changed.Load(); got != int32(len(changes)+2) {
		test.Fatalf("told of %d changes, want the failed one told as well", got)
	}
	if opener.Calls() != 1 || opener.Device(0).Closed() {
		test.Fatal("the device was not kept")
	}
	tun.stop()
	if ok, err := apply(config.TUN{}); ok || err != nil {
		test.Fatalf("a plan for a TUN that stopped = %v, %v; want it not taken", ok, err)
	}
}

func TestTUNTellsWhyItStopped(test *testing.T) {
	failed := errors.New("tt no route yet")
	for _, scenario := range []struct {
		name string
		err  error
		// flows fails building how the flows are carried rather than opening the device.
		flows bool
		want  string
	}{
		{name: "denied", err: fmt.Errorf("tt helper: %w", capture.ErrDenied), want: "TUN denied; apply the config again to retry: "},
		{name: "unsupported", err: errors.ErrUnsupported, want: "TUN unavailable; apply the config again to retry: "},
		{name: "failed", err: failed, want: "TUN failed; retrying: "},
		{name: "flows", err: failed, flows: true, want: "TUN failed; retrying: "},
	} {
		opener := &capturetest.TUNOpener{Err: scenario.err}
		options := Options{Plan: PlanOf(config.TUN{}, capture.Facts{}), Open: opener.Open}
		options.Carry = ttCarry()
		options.Up = func(string) { test.Errorf("%s: told up", scenario.name) }
		options.Changed = func() { test.Errorf("%s: told changed", scenario.name) }
		if scenario.flows {
			opener.Err = nil
			options.Carry = func(context.Context) (capture.Flows, error) { return capture.Flows{}, scenario.err }
		}
		err := New(options).Serve(test.Context())
		if !errors.Is(err, scenario.err) || !strings.HasPrefix(err.Error(), scenario.want) {
			test.Errorf("%s: Serve = %v, want %q and the cause %v", scenario.name, err, scenario.want, scenario.err)
		}
		if scenario.flows == (opener.Calls() != 0) {
			test.Errorf("%s: open calls = %d", scenario.name, opener.Calls())
		}
	}
}
