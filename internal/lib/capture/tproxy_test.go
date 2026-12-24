package capture

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tun"
)

// ttCapture stands in for the packet filter: it records what it opens and hands the handler to the
// test.
type ttCapture struct {
	mu       sync.Mutex
	err      func(tproxy.Config) error
	requests []tproxy.Config
	handler  chan netflow.Handler
}

func ttNewCapture() *ttCapture {
	return &ttCapture{handler: make(chan netflow.Handler, 1)}
}

func (c *ttCapture) tproxy() *DirectTProxy {
	return &DirectTProxy{
		Open: func(ctx context.Context, cfg tproxy.Config) (*tproxy.Capture, error) {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.requests = append(c.requests, cfg)
			if c.err != nil {
				if err := c.err(cfg); err != nil {
					return nil, err
				}
			}
			return &tproxy.Capture{Backend: "tt-pf"}, nil
		},
		Serve: func(ctx context.Context, _ *tproxy.Capture, handler netflow.Handler, _ tproxy.Options) error {
			c.handler <- handler
			<-ctx.Done()
			return ctx.Err()
		},
	}
}

func (c *ttCapture) recorded() []tproxy.Config {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]tproxy.Config(nil), c.requests...)
}

// ttServeTProxy captures with capture until the test ends, and returns once the capture is up.
func ttServeTProxy(test *testing.T, capture *ttCapture, cfg tproxy.Config) (netflow.Handler, *[]string) {
	test.Helper()
	logged, up := &[]string{}, ""
	ctx, cancel := context.WithCancel(context.Background())
	c, err := capture.tproxy().Start(ctx, TProxyOptions{
		Config: cfg,
		Up:     func(backend string) { up = backend },
		Log:    func(line string) { *logged = append(*logged, line) },
		Flows:  Options{Dialer: &net.Dialer{}, ListenConfig: &net.ListenConfig{}},
	})
	if err != nil {
		cancel()
		test.Fatal(err)
	}
	test.Cleanup(func() {
		cancel()
		if err := c.Wait(); err != context.Canceled {
			test.Errorf("Wait = %v, want %v", err, context.Canceled)
		}
	})
	if up != "tt-pf" {
		test.Fatalf("Up(%q), want tt-pf", up)
	}
	return <-capture.handler, logged
}

func TestServeTProxyServesFlowsThroughTheHandler(test *testing.T) {
	handler, _ := ttServeTProxy(test, ttNewCapture(), tproxy.DefaultConfig())
	client := netip.MustParseAddrPort("192.0.2.1:40000")
	test.Run("tcp relayed", func(test *testing.T) {
		local, far := net.Pipe()
		defer far.Close()
		flow := flowtest.NewFlow("tcp", testutil.TCPEcho(test), client, local)
		served := make(chan struct{})
		go func() {
			defer close(served)
			handler.ServeFlow(context.Background(), flow)
		}()
		far.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(far, "ping"); err != nil {
			test.Fatal(err)
		}
		got := make([]byte, 4)
		if _, err := io.ReadFull(far, got); err != nil || string(got) != "ping" || !flow.Accepted() {
			test.Fatalf("echo through the relayed flow = %q, %v, accepted %v; want ping accepted", got, err, flow.Accepted())
		}
		far.Close()
		ttWithin(test, served, "the end of the relayed flow after its client closed")
	})
	test.Run("tcp rejected", func(test *testing.T) {
		// Nothing listens there, so the dial of the TCP handler fails and it rejects the flow.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			test.Fatal(err)
		}
		ln.Close()
		local, far := net.Pipe()
		defer far.Close()
		flow := flowtest.NewFlow("tcp", ln.Addr().(*net.TCPAddr).AddrPort(), client, local)
		handler.ServeFlow(context.Background(), flow)
		if !flow.Rejected() || flow.Accepted() {
			test.Fatalf("flow to a closed port accepted %v, rejected %v; want rejected", flow.Accepted(), flow.Rejected())
		}
	})
	test.Run("udp relayed", func(test *testing.T) {
		target := testutil.UDPEcho(test).AddrPort()
		session := flowtest.NewSession(client, target)
		defer session.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go handler.ServeFlow(ctx, flowtest.NewFlow("udp", target, client, session))
		for _, payload := range []string{"first", "second"} {
			session.Send([]byte(payload), target)
			got, from, ok := session.NextReply(10 * time.Second)
			if !ok || string(got) != payload || from != target {
				test.Fatalf("reply = %q from %s (%v), want %q from %s", got, from, ok, payload, target)
			}
		}
	})
}

func TestServeTProxyFallsBackToTCPAndSinglePortUDPWithoutUDPRelay(test *testing.T) {
	capture := ttNewCapture()
	capture.err = func(cfg tproxy.Config) error {
		for _, r := range cfg.Rules {
			if r.Action == rule.Capture && r.Network != rule.TCP && !(len(r.Ports) == 1 && r.Ports[0].First == r.Ports[0].Last) {
				return fmt.Errorf("tt: no conntrack: %w", errors.ErrUnsupported)
			}
		}
		return nil
	}
	cfg := tproxy.Config{Rules: testutil.Rules(test, "udp->53", "pass->@reserved", "capture:udp->3478,3479", "tcp->192.0.2.0/24:443", "capture->198.51.100.0/24", "udp")}
	_, logged := ttServeTProxy(test, capture, cfg)
	requests := capture.recorded()
	want := testutil.Rules(test, "udp->53", "pass->@reserved", "tcp->192.0.2.0/24:443", "tcp->198.51.100.0/24")
	if len(requests) != 2 || !reflect.DeepEqual(requests[0], cfg) || !reflect.DeepEqual(requests[1].Rules, want) {
		test.Fatalf("opened %+v, want with every rule, then with %v", requests, want)
	}
	if len(*logged) != 1 || !strings.Contains((*logged)[0], "TCP and the UDP of single ports only") {
		test.Fatalf("logged %q, want the fallback", *logged)
	}
}

// ttStuckCapture is a DirectTProxy that serves until its ctx ends or fail is sent why it stops.
func ttStuckCapture(fail <-chan error) *DirectTProxy {
	return &DirectTProxy{
		Open: func(context.Context, tproxy.Config) (*tproxy.Capture, error) {
			return &tproxy.Capture{Backend: "tt-pf"}, nil
		},
		Serve: func(ctx context.Context, _ *tproxy.Capture, _ netflow.Handler, _ tproxy.Options) error {
			select {
			case err := <-fail:
				return err
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		Change: func(context.Context, *tproxy.Capture, tproxy.Config) error { return nil },
	}
}

func TestDirectTProxyTellsWhyItStopped(test *testing.T) {
	broken := errors.New("tt: broken")
	fail := make(chan error, 1)
	tp := ttStuckCapture(fail)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, scenario := range []struct {
		name string
		stop func()
		want error
	}{
		{"failed", func() { fail <- broken }, broken},
		{"ctx ended", cancel, context.Canceled},
	} {
		c, err := tp.Start(ctx, TProxyOptions{})
		if err != nil {
			test.Fatal(err)
		}
		if !tp.Escape().Relayed() {
			test.Errorf("%s: the sockets do not leave the capture while it is up", scenario.name)
		}
		if err := c.Update(ctx, tproxy.Config{}); err != nil {
			test.Errorf("%s: Update = %v", scenario.name, err)
		}
		scenario.stop()
		if err := c.Wait(); err != scenario.want {
			test.Errorf("%s: Wait = %v, want %v", scenario.name, err, scenario.want)
		}
		if tp.Escape().Relayed() {
			test.Errorf("%s: the sockets still leave a capture that stopped", scenario.name)
		}
		if err := c.Update(context.Background(), tproxy.Config{}); !errors.Is(err, net.ErrClosed) {
			test.Errorf("%s: Update once stopped = %v, want net.ErrClosed", scenario.name, err)
		}
	}
}

func TestDirectEscapeSendsToNames(test *testing.T) {
	tp := ttStuckCapture(nil)
	tp.PacketListener = &net.ListenConfig{}
	if _, err := tp.Start(test.Context(), TProxyOptions{}); err != nil {
		test.Fatal(err)
	}
	conn, err := tp.Escape().ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	if err != nil {
		test.Fatal(err)
	}
	defer conn.Close()
	target := testutil.UDPEcho(test).AddrPort()
	if _, err := conn.WriteTo([]byte("ping"), ttName(target.Port())); err != nil {
		test.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 8)
	n, from, err := conn.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "ping" || from.String() != target.String() {
		test.Fatalf("echo = %q from %v, %v", buf[:n], from, err)
	}
}

// ttName is the address localhost at a port.
type ttName uint16

func (ttName) Network() string  { return "udp" }
func (n ttName) String() string { return fmt.Sprintf("localhost:%d", uint16(n)) }

func TestDeniedKeepsWhatHappened(test *testing.T) {
	err := Denied(tun.ErrNotElevated)
	if !errors.Is(err, ErrDenied) || !errors.Is(err, tun.ErrNotElevated) || err.Error() != tun.ErrNotElevated.Error() {
		test.Fatalf("Denied = %v", err)
	}
}
