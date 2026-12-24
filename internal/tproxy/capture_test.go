package tproxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/capture/capturetest"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/netflow/rule"

	systproxy "github.com/wzshiming/tproxy"
)

// ttWait bounds every wait for something that must happen.
const ttWait = 5 * time.Second

// ttServe serves a capture of options through fake until the test ends, and returns it once it is up, with the options
// of its flows.
func ttServe(test *testing.T, options Options, fake *capturetest.TProxy) (*Capture, capture.Options) {
	test.Helper()
	fake.Served = make(chan capture.TProxyOptions, 1)
	up := make(chan string, 1)
	options.TProxy = fake
	options.Up = func(on string) { up <- on }
	options.Carry = func(context.Context) (capture.Flows, error) {
		return capture.Flows{Dialer: &net.Dialer{}, Direct: fake.Escape(), DirectUDP: fake.Escape()}, nil
	}
	c := New(options)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Serve(ctx) }()
	test.Cleanup(func() {
		cancel()
		<-done
	})
	select {
	case on := <-up:
		if on != capturetest.Backend {
			test.Fatalf("the capture is up on %q, want %q", on, capturetest.Backend)
		}
	case <-time.After(ttWait):
		test.Fatal("the capture did not come up")
	}
	return c, (<-fake.Served).Flows
}

func TestTPROXYOpensTheConfiguredCapture(test *testing.T) {
	c := config.TPROXY{
		Backend: config.BackendNFTables,
		Rules:   []string{"tcp->192.168.1.1,@office", "pass->@reserved,@local,@no_proxy", "pass:udp->3478", "tcp", "udp"},
		Sets:    []config.NetworkSet{{Name: "office", Networks: []string{"172.16.0.1", "fd00::/8"}}},
	}
	facts := capture.Facts{NoProxy: []string{"10.0.0.0/8"}}
	fake := &capturetest.TProxy{}
	options := Options{Plan: PlanOf(c, facts)}
	_, flows := ttServe(test, options, fake)
	// What the rules let through leaves through the sockets the capture leaves alone.
	if flows.DNS.DirectDialer != fake.Escape() || flows.DNS.DirectListenConfig != fake.Escape() {
		test.Fatalf("TPROXY served with %+v, want the sockets the capture leaves alone", flows)
	}
	want := systproxy.Config{
		Backend: config.BackendNFTables,
		Rules:   testutil.Rules(test, c.Rules...),
		Sets: rule.Sets{
			"office":           {netip.MustParsePrefix("172.16.0.1/32"), netip.MustParsePrefix("fd00::/8")},
			capture.NoProxySet: {netip.MustParsePrefix("10.0.0.0/8")},
		},
	}
	if got := fake.Request(0); !reflect.DeepEqual(got, want) {
		test.Fatalf("opened TPROXY with %+v, want %+v", got, want)
	}
	// Without no_proxy networks, the rules leave the set out.
	want.Rules = testutil.Rules(test, "udp->53", "tcp->53", "pass->@reserved,@local", "tcp", "udp")
	want.Sets = rule.Sets{"office": want.Sets["office"]}
	facts.NoProxy, c.Rules = []string{"example.invalid"}, nil
	if got := PlanOf(c, facts).Config; !reflect.DeepEqual(got, want) {
		test.Fatalf("the plan without no_proxy networks = %+v, want %+v", got, want)
	}
}

func TestDNSDirectFollowsTheTCPRules(test *testing.T) {
	_, flows := ttServe(test, Options{Plan: PlanOf(config.TPROXY{}, capture.Facts{NoProxy: []string{"203.0.113.0/24"}})}, &capturetest.TProxy{})
	for server, want := range map[string]bool{
		"192.168.1.1:53": true, "127.0.0.53:53": true, "100.100.100.100:53": true, "203.0.113.9:53": true, "[fd00::1]:53": true,
		"8.8.8.8:53": false, "[2001:4860::8]:53": false,
	} {
		if got := flows.DNS.Direct(netip.MustParseAddrPort(server)); got != want {
			test.Errorf("direct(%s) = %v, want %v", server, got, want)
		}
	}
}

func TestTPROXYTakesAPlanInPlace(test *testing.T) {
	fake := &capturetest.TProxy{}
	c, _ := ttServe(test, Options{Plan: PlanOf(config.TPROXY{}, capture.Facts{})}, fake)
	plan := PlanOf(config.TPROXY{
		Rules: []string{"udp->53", "tcp->53", "pass->@reserved,@local,@office", "tcp", "udp"},
		Sets:  []config.NetworkSet{{Name: "office", Networks: []string{"172.16.0.0/12"}}},
	}, capture.Facts{})
	for range 2 {
		// The second time it holds the plan already.
		testutil.Eventually(test, ttWait, "the capture to take the plan", func() bool {
			ok, err := c.Apply(test.Context(), capture.Next[Plan]{Plan: plan})
			if err != nil {
				test.Fatal(err)
			}
			return ok
		})
		if updates := fake.Updated(); len(updates) != 1 || !reflect.DeepEqual(updates[0], plan.Config) {
			test.Fatalf("updates %+v, want one with %+v", updates, plan.Config)
		}
	}
	if runs, _, _ := fake.Counts(); runs != 1 {
		test.Fatalf("capture runs = %d, want the capture kept", runs)
	}
}

func TestTPROXYTellsAFailedUpdate(test *testing.T) {
	fake := &capturetest.TProxy{UpdateErr: errors.New("tt: nft refused the rules")}
	c, _ := ttServe(test, Options{Plan: PlanOf(config.TPROXY{}, capture.Facts{})}, fake)
	testutil.Eventually(test, ttWait, "the update to fail", func() bool {
		ok, err := c.Apply(test.Context(), capture.Next[Plan]{Plan: PlanOf(config.TPROXY{Rules: []string{"tcp"}}, capture.Facts{})})
		return !ok && errors.Is(err, fake.UpdateErr)
	})
}

func TestTPROXYTellsWhyItStopped(test *testing.T) {
	for _, scenario := range []struct {
		name string
		fake *capturetest.TProxy
		want string
	}{
		{name: "denied", fake: &capturetest.TProxy{Denied: true}, want: "TPROXY denied; apply the config again to retry: " + capture.ErrDenied.Error()},
		{name: "open failed", fake: &capturetest.TProxy{Err: errors.New("tt: no packet filter")}, want: "TPROXY failed; retrying: tt: no packet filter"},
		{name: "unsupported", fake: &capturetest.TProxy{Err: errors.ErrUnsupported}, want: "TPROXY unavailable; apply the config again to retry: "},
	} {
		err := New(Options{Common: capture.Common{Carry: func(context.Context) (capture.Flows, error) {
			return capture.Flows{Direct: &net.Dialer{}, DirectUDP: &net.ListenConfig{}}, nil
		}}, Plan: PlanOf(config.TPROXY{}, capture.Facts{}), TProxy: scenario.fake}).Serve(test.Context())
		if err == nil || !strings.HasPrefix(err.Error(), scenario.want) {
			test.Errorf("%s: Serve = %v, want %q", scenario.name, err, scenario.want)
		}
		if scenario.fake.Escape().Relayed() {
			test.Errorf("%s: the sockets still leave through a capture that failed to open", scenario.name)
		}
	}
}
