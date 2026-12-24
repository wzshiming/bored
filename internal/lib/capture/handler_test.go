package capture

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/addrport"
	"github.com/wzshiming/netflow/handler/dns"
)

func TestHandlerServesEachFlowItsWay(test *testing.T) {
	for _, scenario := range []struct {
		name, network, target string
		opts                  Options
		listen                bool
		want                  ttDial
		// idles is whether the session ends by itself once idle.
		idles bool
	}{
		{name: "tcp relayed", network: "tcp", target: "192.0.2.1:443", want: ttDial{network: "tcp", address: "192.0.2.1:443"}},
		{name: "dns over tcp", network: "udp", target: "192.0.2.1:53", want: ttDial{network: "tcp", address: "192.0.2.1:53"}},
		{name: "udp per destination", network: "udp", target: "192.0.2.1:443", want: ttDial{network: "udp", address: "192.0.2.1:443"}},
		{name: "udp full cone", network: "udp", target: "192.0.2.1:443", listen: true, want: ttDial{network: "udp4", address: ":0"}},
		{name: "dns server", network: "udp", target: "192.0.2.1:53", opts: Options{DNS: DNS{Servers: []dns.Upstream{{Network: "tcp", Address: "192.0.2.53:5353"}}}}, want: ttDial{network: "tcp", address: "192.0.2.53:5353"}},
		{name: "dns over tcp full cone", network: "udp", target: "192.0.2.1:53", listen: true, want: ttDial{network: "tcp", address: "192.0.2.1:53"}},
		{name: "udp idle", network: "udp", target: "192.0.2.1:443", opts: Options{UDPIdle: 10 * time.Millisecond}, want: ttDial{network: "udp", address: "192.0.2.1:443"}, idles: true},
		{name: "dns idle", network: "udp", target: "192.0.2.1:53", opts: Options{DNS: DNS{Idle: 10 * time.Millisecond}}, want: ttDial{network: "tcp", address: "192.0.2.1:53"}, idles: true},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			calls := make(chan ttDial, 1)
			opts := scenario.opts
			opts.Dialer = ttRecordingDialer(calls)
			if scenario.listen {
				opts.ListenConfig = ttRecordingListenConfig(calls)
			}
			_, done := ttServeFlow(test, Handler(opts), ttNewFlow(scenario.network, scenario.target))
			want := scenario.want
			want.client = ttClientAddr.String()
			if got := ttWithin(test, calls, "a dial or listen"); got != want {
				test.Fatalf("served %+v, want %+v", got, want)
			}
			if scenario.idles {
				ttWithin(test, done, "the end of the idle session")
			}
		})
	}
}

func TestHandlerWrapsEachAcceptedConnOnce(test *testing.T) {
	for _, scenario := range []struct {
		name, network, target string
		// refused is whether the dial fails, so the flow is rejected and nothing is wrapped.
		refused bool
	}{
		{name: "tcp", network: "tcp", target: "192.0.2.1:443"},
		{name: "dns", network: "udp", target: "192.0.2.1:53"},
		{name: "udp", network: "udp", target: "192.0.2.1:443"},
		{name: "rejected tcp", network: "tcp", target: "192.0.2.1:443", refused: true},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			flow := ttNewFlow(scenario.network, scenario.target)
			flow.accepted = make(chan net.Conn, 1)
			wraps := &ttWraps{}
			var dialer netflow.Dialer = ttPipeDialer{}
			if scenario.refused {
				dialer = ttRecordingDialer(nil)
			}
			cancel, done := ttServeFlow(test, Handler(Options{Dialer: dialer, WrapConn: wraps.wrap}), flow)
			if scenario.refused {
				ttWithin(test, done, "the end of ServeFlow of a flow whose dial failed")
				if !flow.rejected.Load() || len(flow.accepted) != 0 || len(wraps.all()) != 0 {
					test.Fatalf("rejected: %v, accepted %d times, wrapped %d times; want the failed dial to reject the flow unwrapped", flow.rejected.Load(), len(flow.accepted), len(wraps.all()))
				}
				return
			}
			accepted := ttWithin(test, flow.accepted, "the accept of the flow")
			cancel()
			ttWithin(test, done, "the end of ServeFlow once ctx ended")
			wrapped := wraps.all()
			if len(wrapped) != 1 {
				test.Fatalf("WrapConn called %d times, want once", len(wrapped))
			}
			if !wrapped[0].closed.Load() {
				test.Fatalf("wrapped %v not closed by the handler, want the accepted %v closed", wrapped[0].Conn, accepted)
			}
		})
	}
}

func TestHandlerRefusesTheFlowsOfTheDisabledFamilyAtOnce(test *testing.T) {
	for _, scenario := range []struct {
		name    string
		opts    Options
		network string
		target  string
		refused bool
	}{
		{"IPv6 TCP without IPv6", Options{NoIPv6: true}, "tcp", "[2001::1]:443", true},
		{"IPv6 UDP without IPv6", Options{NoIPv6: true}, "udp", "[2001::1]:443", true},
		{"IPv4 TCP without IPv6", Options{NoIPv6: true}, "tcp", "192.0.2.1:443", false},
		{"IPv4-mapped TCP without IPv4", Options{NoIPv4: true}, "tcp", "[::ffff:192.0.2.1]:443", true},
		{"IPv6 TCP without IPv4", Options{NoIPv4: true}, "tcp", "[2001::1]:443", false},
		{"IPv6 TCP with both", Options{}, "tcp", "[2001::1]:443", false},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			var dials atomic.Int32
			opts := scenario.opts
			opts.Dialer = netflow.DialFunc(func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)
				return nil, errors.ErrUnsupported
			})
			flow := ttNewFlow(scenario.network, scenario.target)
			flow.refuse = true
			Handler(opts).ServeFlow(context.Background(), flow.typed())
			if !flow.rejected.Load() {
				test.Fatal("the flow was neither served nor rejected")
			}
			if refused := dials.Load() == 0; refused != scenario.refused && scenario.network == "tcp" {
				test.Fatalf("dialed %d times, want refused = %v", dials.Load(), scenario.refused)
			}
		})
	}
}

// The conn a wrapped UDP flow accepts tells when it has a datagram as the one below the wrapper does, and keeps the
// datagrams and the close of the wrapper.
func TestWrapHandlerKeepsTheWaitOfAUDPConn(test *testing.T) {
	failure := errors.New("waited")
	for _, scenario := range []struct {
		name string
		conn func(flow *ttFlow) net.Conn
		want error
	}{
		{name: "tells", conn: func(flow *ttFlow) net.Conn {
			return ttWaitingConn{&ttSessionConn{flow: flow, closed: make(chan struct{})}, failure}
		}, want: failure},
		{name: "cannot tell", conn: func(flow *ttFlow) net.Conn {
			return &ttSessionConn{flow: flow, closed: make(chan struct{})}
		}, want: errors.ErrUnsupported},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			flow := ttNewFlow("udp", "192.0.2.1:443")
			flow.conn = scenario.conn(flow)
			flow.replies = make(chan []byte, 1)
			wraps := &ttWraps{}
			served := false
			wrapHandler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
				served = true
				uf, ok := netflow.AsUDP(f)
				if !ok {
					test.Fatalf("the handler is given a %T, want a UDP flow", f)
				}
				conn, err := uf.AcceptUDP()
				if err != nil {
					test.Fatal(err)
				}
				defer conn.Close()
				if err := conn.(interface{ WaitRead() error }).WaitRead(); !errors.Is(err, scenario.want) {
					test.Fatalf("the wait ends with %v, want %v", err, scenario.want)
				}
				b := make([]byte, 1500)
				n, source, err := addrport.ReadFrom(conn, b)
				if err != nil || !bytes.Equal(b[:n], flow.query) || source != flow.target {
					test.Fatalf("read %q from %v, %v, want the query from %v", b[:n], source, err, flow.target)
				}
				if _, err := addrport.WriteTo(conn, []byte("reply"), source); err != nil {
					test.Fatal(err)
				}
				if got := <-flow.replies; string(got) != "reply" {
					test.Fatalf("the client is sent %q", got)
				}
			}), func(_ netflow.Flow, conn net.Conn) net.Conn { return wraps.wrap(conn) }).ServeFlow(test.Context(), flow.typed())
			if wrapped := wraps.all(); !served || len(wrapped) != 1 || !wrapped[0].closed.Load() {
				test.Fatalf("served %v, wrapped %d times, want the one wrapped conn closed", served, len(wrapped))
			}
		})
	}
}

// ttWaitingConn is a session that waits for a datagram with the result err.
type ttWaitingConn struct {
	*ttSessionConn
	err error
}

func (conn ttWaitingConn) WaitRead() error { return conn.err }
