package engine

import (
	"context"
	"maps"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/admin/metrics"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/socks5"
)

func TestProxyUDPModes(test *testing.T) {
	for _, scenario := range []struct {
		name string
		way  bool
		udp  config.UDP
		// noProxy is the no_proxy list, any of whose entries may name a destination of a SOCKS5 client.
		noProxy []string
		// associations are the destinations each way association carried, sorted; sockets the sender ports the destinations
		// saw; connections those the proxy counts, unless its server sends the datagrams itself.
		associations         []int
		sockets, connections int
		blocked              bool
	}{
		{name: "proxy full cone", way: true, udp: config.UDP{Mode: config.UDPModeProxy, NAT: config.UDPNATFullCone}, associations: []int{2}, sockets: 1, connections: 1},
		{name: "proxy symmetric", way: true, udp: config.UDP{Mode: config.UDPModeProxy, NAT: config.UDPNATSymmetric}, associations: []int{1, 1}, sockets: 2, connections: 2},
		{name: "proxy with no_proxy", way: true, udp: config.UDP{Mode: config.UDPModeProxy}, noProxy: []string{"example.com"}, associations: []int{1, 1}, sockets: 2, connections: 2},
		{name: "proxy without way", udp: config.UDP{Mode: config.UDPModeProxy}, sockets: 1, connections: 1},
		{name: "direct", way: true, udp: config.UDP{Mode: config.UDPModeDirect}, sockets: 1, connections: 1},
		{name: "direct symmetric", way: true, udp: config.UDP{Mode: config.UDPModeDirect, NAT: config.UDPNATSymmetric}, sockets: 2, connections: 1},
		// Without a mode the SOCKS5 server of the proxy sends the datagrams itself, not by the way.
		{name: "absent", way: true, sockets: 1},
		{name: "block", way: true, udp: config.UDP{Mode: config.UDPModeBlock}, blocked: true},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			way := startWaySOCKS5(test, "", "")
			address := ""
			if scenario.way {
				address = way.address
			}
			app, listener := ttListenerUDPApp(test, address, scenario.udp, scenario.noProxy...)
			if scenario.blocked {
				client, err := socks5.NewDialer("socks5://" + listener)
				if err != nil {
					test.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), ttWait)
				defer cancel()
				if conn, err := client.DialContext(ctx, "udp", testutil.UDPEcho(test).String()); err == nil {
					conn.Close()
					test.Fatal("UDP dial through a proxy that blocks UDP succeeded, want it refused")
				}
			} else {
				conn, control := ttListenerAssociate(test, listener)
				echoes := []*net.UDPAddr{ttUDPPortEcho(test), ttUDPPortEcho(test)}
				ports := map[string]string{}
				for _, echo := range []*net.UDPAddr{echoes[0], echoes[1], echoes[0]} {
					port := ttListenerSenderPort(test, conn, echo)
					if seen, ok := ports[echo.String()]; ok && seen != port {
						test.Fatalf("%s saw sender ports %s and %s, want one socket per destination", echo, seen, port)
					}
					ports[echo.String()] = port
				}
				if sockets := len(slices.Compact(slices.Sorted(maps.Values(ports)))); sockets != scenario.sockets {
					test.Fatalf("destinations saw sender ports %v, want %d sockets", ports, scenario.sockets)
				}
				connections := app.metrics.Connections("")
				if len(connections) != scenario.connections || slices.ContainsFunc(connections, func(connection metrics.RuleConnection) bool {
					return connection.Client != control || connection.Target != echoes[0].String() && connection.Target != echoes[1].String()
				}) {
					test.Fatalf("connections = %+v, want %d from %s to %v", connections, scenario.connections, control, echoes)
				}
			}
			var carried []int
			for _, association := range way.recorded() {
				carried = append(carried, len(association.sent()))
			}
			if slices.Sort(carried); !slices.Equal(carried, scenario.associations) {
				test.Fatalf("way associations carried %v destinations, want %v", carried, scenario.associations)
			}
		})
	}
}

func TestProxyUDPIdleEndsIdleWayAssociation(test *testing.T) {
	way := startWaySOCKS5(test, "", "")
	_, listener := ttListenerUDPApp(test, way.address, config.UDP{Mode: config.UDPModeProxy, NAT: config.UDPNATSymmetric, Idle: config.Duration(time.Second)})
	conn, _ := ttListenerAssociate(test, listener)
	guard := time.AfterFunc(2*ttWait, func() { conn.Close() })
	defer guard.Stop()
	idled, other := testutil.UDPEcho(test), testutil.UDPEcho(test)
	exchange := func(to net.Addr) {
		if _, err := conn.WriteTo([]byte("x"), to); err != nil {
			test.Fatal(err)
		}
		if _, _, err := conn.ReadFrom(make([]byte, 8)); err != nil {
			test.Fatal(err)
		}
	}
	exchange(idled)
	recorded := way.recorded()
	if len(recorded) != 1 {
		test.Fatalf("way associations %d after one destination, want one", len(recorded))
	}
	deadline := time.After(ttWait)
	for {
		select {
		case <-recorded[0].closed:
			return
		case <-time.After(100 * time.Millisecond):
			exchange(other)
		case <-deadline:
			test.Fatalf("way association still open %v after it idled past udp.idle of 1s", ttWait)
		}
	}
}

// ttListenerUDPApp reloads an app with one SOCKS5 proxy whose way goes through the SOCKS5 server at server, or that
// names none when empty, the udp settings udp and the no_proxy list noProxy, and returns it with the address the proxy
// listens on.
func ttListenerUDPApp(test *testing.T, server string, udp config.UDP, noProxy ...string) (*testApp, string) {
	test.Helper()
	envShuntSetenv(test, "", "")
	conf := &config.Config{UDP: udp, NoProxy: config.NoProxy{List: noProxy}}
	proxy := config.Proxy{Listen: ttLoopback(0), Protocols: []config.Protocol{{Type: config.ProtocolSOCKS5}}}
	if server != "" {
		conf.Ways = []config.Way{{Name: "out", Hops: []config.Hop{{"socks5://" + server}}}}
		proxy.ForwardWay = "out"
	}
	conf.Proxies = []config.Proxy{testutil.Named("proxy", proxy)}
	app := newTestApp(test, conf)
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	status := app.Status()
	if len(status.Rules) != 1 || !status.Rules[0].Running {
		test.Fatalf("proxy not running: %+v", status)
	}
	return app, status.Rules[0].Address
}

// ttListenerAssociate opens a UDP association through the SOCKS5 proxy at listener and returns it with its control
// connection's local address, the association's client.
func ttListenerAssociate(test *testing.T, listener string) (net.PacketConn, string) {
	test.Helper()
	client, err := socks5.NewDialer("socks5://" + listener)
	if err != nil {
		test.Fatal(err)
	}
	var control string
	client.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err == nil {
			control = conn.LocalAddr().String()
		}
		return conn, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), ttWait)
	defer cancel()
	conn, err := client.DialContext(ctx, "udp", testutil.UDPEcho(test).String())
	if err != nil {
		test.Fatalf("UDP dial through the proxy: %v", err)
	}
	test.Cleanup(func() { conn.Close() })
	packet, ok := conn.(net.PacketConn)
	if !ok {
		test.Fatalf("socks5 UDP conn %T is not a net.PacketConn", conn)
	}
	return packet, control
}

// ttUDPPortEcho serves UDP on IPv4 loopback until the test ends, answering each datagram with its sender's port.
func ttUDPPortEcho(test *testing.T) *net.UDPAddr {
	test.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 64)
		for {
			_, source, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			conn.WriteToUDP([]byte(strconv.Itoa(source.Port)), source)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr)
}

// ttListenerSenderPort sends a datagram from an association to a ttUDPPortEcho and returns the sender port it saw.
func ttListenerSenderPort(test *testing.T, conn net.PacketConn, echo *net.UDPAddr) string {
	test.Helper()
	if _, err := conn.WriteTo([]byte("x"), echo); err != nil {
		test.Fatalf("write to %s: %v", echo, err)
	}
	// The wait ends by closing conn, whose reads may ignore deadlines.
	guard := time.AfterFunc(ttWait, func() { conn.Close() })
	defer guard.Stop()
	buf := make([]byte, 64)
	n, source, err := conn.ReadFrom(buf)
	if err != nil || source.String() != echo.String() {
		test.Fatalf("read %q from %v, %v; want the sender port from %s", buf[:n], source, err, echo)
	}
	return string(buf[:n])
}
