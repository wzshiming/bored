package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bridge"

	dnsflow "github.com/wzshiming/netflow/handler/dns"
)

// recorder dials as this machine does, and keeps by what name it was asked to.
type recorder struct{ dialed []string }

func (r *recorder) by(name string) bridge.Dialer {
	return bridge.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		r.dialed = append(r.dialed, name)
		return (&net.Dialer{}).DialContext(ctx, network, address)
	})
}

// A resolver is asked through the way that resolves by it, by another way or from this machine; the queries that do not go
// through the way are shared by what leaves by it.
func TestForWay(t *testing.T) {
	server := testutil.DNSZone(t, map[string][]netip.Addr{"app.jumpway.test": {netip.MustParseAddr("127.0.0.1")}})
	for name, test := range map[string]struct {
		resolver config.Resolver
		by       string
		shared   bool
	}{
		"own way":         {config.Resolver{}, "chain", false},
		"own way by name": {config.Resolver{ForwardWay: "resolved"}, "chain", false},
		"another way":     {config.Resolver{ForwardWay: "other"}, "local by other", true},
		"direct":          {config.Resolver{Direct: true}, "direct", true},
	} {
		t.Run(name, func(t *testing.T) {
			test.resolver.Servers = []string{"tcp://" + server.TCP.String()}
			var dials recorder
			rs := NewResolvers(config.DNS{Resolvers: []config.Resolver{testutil.Named("local", test.resolver)}}, Options{
				Direct: Transport{Dialer: dials.by("direct")},
				Way: func(_ context.Context, resolver, way string) (Transport, error) {
					return Transport{Dialer: dials.by(resolver + " by " + way)}, nil
				},
				Hosts: &LiveHosts{},
			})
			by, shared, err := rs.ForWay(t.Context(), "local", "resolved", dials.by("chain"))
			if err != nil || shared != test.shared {
				t.Fatalf("ForWay = shared %v, %v; want %v", shared, err, test.shared)
			}
			addrs, err := by.LookupNetIP(t.Context(), "app.jumpway.test")
			if err != nil || !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr("127.0.0.1")}) {
				t.Fatalf("addresses = %v, %v", addrs, err)
			}
			if got := slices.Compact(dials.dialed); !slices.Equal(got, []string{test.by}) {
				t.Errorf("asked by %q, want %q", got, test.by)
			}
		})
	}
}

// The hosts of a resolver answer before its servers, as they are at each query.
func TestForWayAnswersByTheHosts(t *testing.T) {
	live := &LiveHosts{}
	c := func(domain string) config.DNS {
		return config.DNS{Resolvers: []config.Resolver{{Name: "lan", Servers: []string{"tcp://192.0.2.1"}, Direct: true, Hosts: map[string][]string{domain: {"127.0.0.1"}}}}}
	}
	live.Set(c("app.jumpway.test"), noFiles)
	refused := errors.New("not asked")
	by, _, err := NewResolvers(c("app.jumpway.test"), Options{Hosts: live, Direct: Transport{
		Dialer: bridge.DialFunc(func(context.Context, string, string) (net.Conn, error) { return nil, refused }),
	}}).ForWay(t.Context(), "lan", "resolved", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{"app.jumpway.test", "other.jumpway.test"} {
		live.Set(c(domain), noFiles)
		if addrs, err := by.LookupNetIP(t.Context(), domain); err != nil || !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr("127.0.0.1")}) {
			t.Fatalf("addresses of %s = %v, %v", domain, addrs, err)
		}
	}
}

func TestForWayWithoutAResolverOrItsWay(t *testing.T) {
	failure := errors.New("no such hop")
	rs := NewResolvers(config.DNS{Resolvers: []config.Resolver{{Name: "far", ForwardWay: "other"}}}, Options{
		Hosts: &LiveHosts{},
		Way:   func(context.Context, string, string) (Transport, error) { return Transport{}, failure },
	})
	if by, shared, err := rs.ForWay(t.Context(), "none", "", nil); by != nil || shared || err != nil {
		t.Errorf("ForWay of no resolver = %v, %v, %v", by, shared, err)
	}
	const want = `resolver "far": way "other": no such hop`
	if _, _, err := rs.ForWay(t.Context(), "far", "", nil); !errors.Is(err, failure) || err.Error() != want {
		t.Errorf("ForWay = %v, want %s", err, want)
	}
	if _, err := rs.ForCapture(t.Context(), "far", ""); !errors.Is(err, failure) || err.Error() != want {
		t.Errorf("ForCapture = %v, want %s", err, want)
	}
}

// packets is a listener of packets told apart from another.
type packets struct{ net.ListenConfig }

// A capture asks the servers of its resolver by its own way, by the way the resolver names or from this machine, and
// names none without a resolver.
func TestForCapture(t *testing.T) {
	direct, other := &recorder{}, &recorder{}
	directUDP, otherUDP := &packets{}, &packets{}
	servers := []string{"udp://9.9.9.9", "tcp://1.1.1.1:5353", "tls://1.0.0.1", "tls://8.8.8.8?sni=dns.google"}
	rs := NewResolvers(config.DNS{Resolvers: []config.Resolver{
		{Name: "own", Servers: servers, Idle: 3}, {Name: "far", Servers: servers, ForwardWay: "other"}, {Name: "near", Servers: servers, Direct: true},
	}}, Options{
		Direct: Transport{Dialer: direct.by("direct"), ListenConfig: directUDP},
		Way: func(context.Context, string, string) (Transport, error) {
			return Transport{Dialer: other.by("other"), ListenConfig: otherUDP}, nil
		},
		Hosts: &LiveHosts{},
	})
	want := []dnsflow.Upstream{
		{Network: "udp", Address: "9.9.9.9:53"}, {Network: "tcp", Address: "1.1.1.1:5353"},
		{Network: "tcp", Address: "1.0.0.1:853", TLS: true, ServerName: "1.0.0.1"}, {Network: "tcp", Address: "8.8.8.8:853", TLS: true, ServerName: "dns.google"},
	}
	dials := func(dialer bridge.Dialer) {
		if conn, err := dialer.DialContext(t.Context(), "tcp", "127.0.0.1:1"); err == nil {
			conn.Close()
		}
	}
	for _, name := range []string{"own", "far", "near", ""} {
		answers, err := rs.ForCapture(t.Context(), name, "way")
		if err != nil {
			t.Fatal(err)
		}
		if name == "" && len(answers.Servers) != 0 || name != "" && !slices.Equal(answers.Servers, want) {
			t.Errorf("%q: servers = %+v, want %+v", name, answers.Servers, want)
		}
		if answers.Hosts() != nil {
			t.Errorf("%q: hosts without any", name)
		}
		switch name {
		case "far":
			if dials(answers.Dialer); answers.ListenConfig != otherUDP || len(other.dialed) != 1 {
				t.Errorf("%q does not ask by the other way", name)
			}
		case "near":
			if !answers.Direct || answers.Dialer != nil || answers.ListenConfig != nil {
				t.Errorf("%q does not ask from this machine", name)
			}
		default:
			if answers.Direct || answers.Dialer != nil || answers.ListenConfig != nil {
				t.Errorf("%q does not leave the queries to the capture", name)
			}
		}
	}
	if answers, _ := rs.ForCapture(t.Context(), "far", "other"); answers.Dialer != nil {
		t.Error("the resolver that names the way of the capture does not leave the queries to it")
	}
	if answers, _ := rs.ForCapture(t.Context(), "own", "way"); answers.Idle != 3 {
		t.Errorf("idle = %v, want 3", answers.Idle)
	}
}

// A change of a resolver or of its way changes its fingerprint, one of its hosts does not.
func TestFingerprint(t *testing.T) {
	base := config.Resolver{Servers: []string{"1.1.1.1"}, ForwardWay: "via"}
	of := func(change func(*config.Resolver), way string) string {
		r := base
		change(&r)
		return Fingerprint(config.DNS{Resolvers: []config.Resolver{testutil.Named("g", r)}}, "g", func(name string) string { return name + way })
	}
	same := func(*config.Resolver) {}
	before := of(same, "")
	for name, test := range map[string]struct {
		after   string
		changed bool
	}{
		"nothing": {of(same, ""), false},
		"way":     {of(same, " by another hop"), true},
		"servers": {of(func(r *config.Resolver) { r.Servers = []string{"9.9.9.9"} }, ""), true},
		"idle":    {of(func(r *config.Resolver) { r.Idle = 3 }, ""), true},
		"direct":  {of(func(r *config.Resolver) { r.ForwardWay, r.Direct = "", true }, ""), true},
		"hosts": {of(func(r *config.Resolver) {
			r.Hosts, r.SystemHosts = map[string][]string{"nas.lan": {"192.168.1.2"}}, true
			r.HostsFiles = []config.HostsFile{{URL: "https://example.com/hosts", Download: config.Download{ForwardWay: "plain"}}}
		}, ""), false},
	} {
		if changed := test.after != before; changed != test.changed {
			t.Errorf("%s: the fingerprint changed %v, want %v", name, changed, test.changed)
		}
	}
	if text := Fingerprint((config.DNS{}), "g", nil); text != "" {
		t.Errorf("the fingerprint of no resolver = %q", text)
	}
}
