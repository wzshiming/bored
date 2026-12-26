package metrics

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/netflow"
	"golang.org/x/net/dns/dnsmessage"
)

// ttReply is the DNS reply that answers name with addresses, by way of another name.
func ttReply(t *testing.T, name string, addresses ...string) []byte {
	t.Helper()
	asked := dnsmessage.MustNewName(name)
	header := dnsmessage.ResourceHeader{Name: asked, Class: dnsmessage.ClassINET}
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{{Name: asked, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers:   []dnsmessage.Resource{{Header: header, Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("edge.example.net.")}}},
	}
	for _, address := range addresses {
		var body dnsmessage.ResourceBody
		if ip := netip.MustParseAddr(address); ip.Is4() {
			body = &dnsmessage.AResource{A: ip.As4()}
		} else {
			body = &dnsmessage.AAAAResource{AAAA: ip.As16()}
		}
		message.Answers = append(message.Answers, dnsmessage.Resource{Header: header, Body: body})
	}
	reply, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return reply
}

func TestRegistryNamesConnectionsByDNSReplies(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "tun", Local: ttTUNAddresses}})
	registry.lookup = nil
	registry.RecordDNS(ttReply(t, "Example.COM.", "192.0.2.80", "2001:db8::80"))
	registry.RecordDNS([]byte("not dns"))
	ctx := netflow.WithClientAddr(context.Background(), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("198.18.0.1:50000")))
	for _, target := range []string{"192.0.2.80:443", "[2001:db8::80]:443", "192.0.2.81:443"} {
		conn := registry.Rule("tun").WrapPacketConn(ctx, &ttPacketConn{reads: make(chan ttPacket)})
		if _, err := conn.WriteTo([]byte("x"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort(target))); err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]string{"192.0.2.80:443": "example.com", "[2001:db8::80]:443": "example.com", "192.0.2.81:443": ""}
	rule := gather(t, registry).Rules[0]
	for _, connection := range rule.Connections {
		if connection.Host != want[connection.Target] {
			t.Errorf("connection to %s has host %q, want %q", connection.Target, connection.Host, want[connection.Target])
		}
	}
	for _, target := range rule.Targets {
		if target.Host != want[target.Address] {
			t.Errorf("target %s has host %q, want %q", target.Address, target.Host, want[target.Address])
		}
	}
	if len(rule.Connections) != 3 || len(rule.Targets) != 3 {
		t.Fatalf("connections %+v and targets %+v, want three each", rule.Connections, rule.Targets)
	}
}

// TestTargetsKeepTheirHost has the metrics tell the name of a target once its connection closed, whenever the name becomes
// known or changes, with one series of counts and after the hosts forgot the address.
func TestTargetsKeepTheirHost(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "tun"}})
	dialer := wrapDialer(registry.Rule("tun"), bridge.DialFunc(func(context.Context, string, string) (net.Conn, error) {
		return nil, net.ErrClosed
	}))
	dials := int64(0)
	dial := func() {
		dials++
		if _, err := dialer.DialContext(t.Context(), "tcp", "192.0.2.80:443"); err == nil {
			t.Fatal("dial succeeded")
		}
	}
	check := func(when, host string) {
		t.Helper()
		targets := gather(t, registry).Rules[0].Targets
		if len(targets) != 1 || targets[0].Host != host || targets[0].Stats.Dials != dials {
			t.Fatalf("%s: targets %+v, want one of host %q and %d dials", when, targets, host, dials)
		}
	}
	forget := func() {
		for index := range 2*maxHosts + 1 {
			registry.RecordDNS(ttReply(t, "other.example.", netip.AddrFrom4([4]byte{10, 0, byte(index >> 8), byte(index)}).String()))
		}
		if host := registry.hosts.host("192.0.2.80:443"); host != "" {
			t.Fatalf("the hosts still have %q", host)
		}
	}
	dial()
	check("without a reply", "")
	registry.RecordDNS(ttReply(t, "first.example.", "192.0.2.80"))
	check("a reply after the dial", "first.example")
	forget()
	check("forgotten after a scrape", "first.example")
	registry.RecordDNS(ttReply(t, "second.example.", "192.0.2.80"))
	dial()
	forget()
	check("forgotten after a dial", "second.example")
	// A name is any bytes, a label only text.
	registry.RecordDNS(ttReply(t, "\xffthird.example.", "192.0.2.80"))
	check("a name that is not text", "\ufffdthird.example")
	registry.Reset()
	if rule := gather(t, registry).Rules[0]; len(rule.Targets) != 0 {
		t.Fatalf("targets %+v after a reset, want none", rule.Targets)
	}
}

func TestCollectorTargetInfo(t *testing.T) {
	registry := collectorRegistry(t)
	registry.RecordDNS(ttReply(t, "example.com.", "192.0.2.80"))
	registry.mu.Lock()
	registry.rules["a"].target(targetKey{network: "tcp", address: "192.0.2.80:443", via: "ssh://h:22"})
	registry.mu.Unlock()
	const expected = `# HELP jumpway_target_info Host name a DNS reply through the capture last answered with the address of the target, for each target with one.
# TYPE jumpway_target_info gauge
jumpway_target_info{host="example.com",network="tcp",rule="a",target="192.0.2.80:443",via="ssh://h:22"} 1
`
	collector := NewCollector(registry)
	if problems, err := testutil.CollectAndLint(collector); err != nil || len(problems) != 0 {
		t.Fatalf("lint = %v, %v", problems, err)
	}
	if err := testutil.CollectAndCompare(collector, strings.NewReader(expected), "jumpway_target_info"); err != nil {
		t.Fatal(err)
	}
}
