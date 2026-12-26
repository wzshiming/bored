package capture

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/bored/internal/lib/await"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/addrport"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tun"
)

// OpenTUN is tun.Open, which needs administrator privileges: without them the error wraps ErrDenied.
func OpenTUN(ctx context.Context, cfg tun.Config) (*tun.Device, error) {
	device, err := tun.Open(ctx, cfg)
	if errors.Is(err, tun.ErrNotElevated) {
		return nil, Denied(err)
	}
	return device, err
}

// DirectTProxy is the TProxy of the system, which needs administrator privileges. Its zero value is
// ready to use; a test replaces the packet filter and the sockets with fakes of its own.
type DirectTProxy struct {
	// Open opens the capture; nil means tproxy.Open, for which the process needs administrator privileges.
	Open func(context.Context, tproxy.Config) (*tproxy.Capture, error)
	// Serve serves the Capture of Open until ctx ends; nil means tproxy.Serve.
	Serve func(context.Context, *tproxy.Capture, netflow.Handler, tproxy.Options) error
	// Change changes the rules of the Capture of Open; nil means tproxy.Capture.Update.
	Change func(context.Context, *tproxy.Capture, tproxy.Config) error
	// Dialer and PacketListener open the sockets of Escape while a capture is up; nil means Sockets.
	Dialer         netflow.Dialer
	PacketListener netflow.PacketListener
	// Routes returns the destinations of the TUN that runs beside the capture, which its Sockets keep off, as they are at
	// each dial; nil means none.
	Routes func() netset.Prefixes

	escape directEscape
}

var errNotElevated = errors.New("tproxy: changing the packet filter needs administrator privileges; run as root or administrator")

// Escape implements TProxy.
func (t *DirectTProxy) Escape() Escape { return &t.escape }

// Start implements TProxy.
func (t *DirectTProxy) Start(ctx context.Context, opts TProxyOptions) (TProxyCapture, error) {
	open, serve, change := t.Open, t.Serve, t.Change
	if open == nil {
		if !isElevated() {
			return nil, Denied(errNotElevated)
		}
		open = tproxy.Open
	}
	if serve == nil {
		serve = tproxy.Serve
	}
	if change == nil {
		change = func(ctx context.Context, c *tproxy.Capture, cfg tproxy.Config) error { return c.Update(ctx, cfg) }
	}
	logLine := opts.Log
	if logLine == nil {
		logLine = func(string) {}
	}
	c := &directCapture{change: change, log: logLine, done: make(chan struct{})}
	cfg, sockets := opts.Config, NewSockets(opts.Config.Mark, t.Routes)
	out := &escapeSockets{dialer: t.Dialer, packet: t.PacketListener}
	if out.dialer == nil {
		out.dialer = sockets
	}
	if out.packet == nil {
		out.packet = sockets
	}
	// The sockets leave the capture from before its first rule is in place until its last is gone.
	t.escape.sockets.Store(out)
	stopped := func() { t.escape.sockets.CompareAndSwap(out, nil) }

	err := c.withFallback(cfg, func(cfg tproxy.Config) (err error) {
		c.capture, err = open(ctx, cfg)
		return err
	})
	if err != nil {
		stopped()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if opts.Up != nil {
		opts.Up(c.capture.Backend)
	}
	serveCtx, cancel := context.WithCancel(ctx)
	go func() {
		defer close(c.done)
		defer cancel()
		err := serve(serveCtx, c.capture, Handler(opts.Flows), tproxy.Options{Logger: log.New(lineWriter(logLine), "", 0)})
		stopped()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		c.err = err
	}()
	return c, nil
}

// directCapture is a capture of DirectTProxy.
type directCapture struct {
	capture *tproxy.Capture
	change  func(context.Context, *tproxy.Capture, tproxy.Config) error
	log     func(line string)

	// mu serializes the updates and guards dropped, which tells that the capture goes without the UDP this machine
	// cannot capture.
	mu      sync.Mutex
	dropped bool

	// done is closed once the capture stopped, with why in err.
	done chan struct{}
	err  error
}

func (c *directCapture) Update(ctx context.Context, cfg tproxy.Config) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.done:
		return fmt.Errorf("tproxy: update the capture: %w", net.ErrClosed)
	default:
	}
	return c.withFallback(cfg, func(cfg tproxy.Config) error { return c.change(ctx, c.capture, cfg) })
}

func (c *directCapture) Wait() error {
	<-c.done
	return c.err
}

// withFallback applies cfg, and again without the UDP of more than one port when this machine cannot tell where a
// datagram was sent, which only that needs.
func (c *directCapture) withFallback(cfg tproxy.Config, apply func(tproxy.Config) error) error {
	if c.dropped {
		cfg.Rules, _ = withoutUDPRelay(cfg.Rules)
		return apply(cfg)
	}
	err := apply(cfg)
	if !errors.Is(err, errors.ErrUnsupported) {
		return err
	}
	rules, changed := withoutUDPRelay(cfg.Rules)
	if !changed {
		return err
	}
	c.log(fmt.Sprintf("tproxy: capturing TCP and the UDP of single ports only: %v", err))
	cfg.Rules = rules
	if err := apply(cfg); err != nil {
		return err
	}
	c.dropped = true
	return nil
}

// withoutUDPRelay returns rules without those that capture the UDP of more than one port, which keep TCP when they
// capture both, and whether that changed any.
func withoutUDPRelay(rules []rule.Rule) (kept []rule.Rule, changed bool) {
	for _, r := range rules {
		single := len(r.Ports) == 1 && r.Ports[0].First == r.Ports[0].Last
		if r.Action != rule.Capture || r.Network == rule.TCP || single {
			kept = append(kept, r)
			continue
		}
		changed = true
		if r.Network == rule.AnyNetwork {
			r.Network = rule.TCP
			kept = append(kept, r)
		}
	}
	return kept, changed
}

// lineWriter calls itself with each line a log.Logger writes.
type lineWriter func(line string)

func (w lineWriter) Write(p []byte) (int, error) {
	w(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// directEscape is the Escape of DirectTProxy.
type directEscape struct {
	// sockets are those of the capture that is up, nil without one.
	sockets atomic.Pointer[escapeSockets]
}

type escapeSockets struct {
	dialer netflow.Dialer
	packet netflow.PacketListener
}

func (e *directEscape) Relayed() bool { return e.sockets.Load() != nil }

func (e *directEscape) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if s := e.sockets.Load(); s != nil {
		return s.dialer.DialContext(ctx, network, address)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

func (e *directEscape) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return e.ListenPacketTo(ctx, network, address, "")
}

func (e *directEscape) ListenPacketTo(ctx context.Context, network, address, destination string) (net.PacketConn, error) {
	s := e.sockets.Load()
	if s == nil {
		var lc net.ListenConfig
		return lc.ListenPacket(ctx, network, address)
	}
	listen := s.packet.ListenPacket
	if to, ok := s.packet.(interface {
		ListenPacketTo(ctx context.Context, network, address, destination string) (net.PacketConn, error)
	}); ok && destination != "" {
		listen = func(ctx context.Context, network, address string) (net.PacketConn, error) {
			return to.ListenPacketTo(ctx, network, address, destination)
		}
	}
	conn, err := listen(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if c, ok := conn.(*net.UDPConn); ok {
		socket := await.Ahead(c)
		return &namedPacketConn{UDPConn: c, socket: socket, network: network, resolver: &net.Resolver{PreferGo: true, Dial: e.DialContext}}, nil
	}
	return conn, nil
}

// namedPacketConn is a UDP socket that sends a datagram to a name as well, which it looks up out of the capture.
type namedPacketConn struct {
	*net.UDPConn
	// socket is what reads and writes the UDPConn, see await.Ahead.
	socket   net.PacketConn
	network  string
	resolver *net.Resolver
}

// lookupTimeout bounds the lookup of the name a datagram is sent to.
const lookupTimeout = 10 * time.Second

// WriteTo sends p to addr, looking its name up first unless it is a *net.UDPAddr.
func (c *namedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if a, ok := addr.(*net.UDPAddr); ok {
		return c.socket.WriteTo(p, a)
	}
	target, err := c.lookup(addr)
	if err != nil {
		return 0, &net.OpError{Op: "write", Net: c.network, Source: c.LocalAddr(), Addr: addr, Err: err}
	}
	return addrport.WriteTo(c.socket, p, target)
}

// WriteToAddrPort writes as WriteTo does to an IP address, without a *net.UDPAddr for it; see package addrport.
func (c *namedPacketConn) WriteToAddrPort(p []byte, addr netip.AddrPort) (int, error) {
	return addrport.WriteTo(c.socket, p, addr)
}

// NetPacketConn is the conn its datagrams go through, see addrport.TryWriteTo and datagram.Waiter.
func (c *namedPacketConn) NetPacketConn() net.PacketConn { return c.socket }

// ReadFromAddrPort reads as ReadFrom does, without a *net.UDPAddr for the source; see package addrport.
func (c *namedPacketConn) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	return addrport.ReadFrom(c.socket, p)
}

func (c *namedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) { return c.socket.ReadFrom(p) }

// Connect tells the only peer of the socket; see await.Connect.
func (c *namedPacketConn) Connect(peer netip.AddrPort) { await.Connect(c.socket, peer) }

// lookup is addr in the family of the socket.
func (c *namedPacketConn) lookup(addr net.Addr) (netip.AddrPort, error) {
	if addr == nil {
		return netip.AddrPort{}, errors.New("no address to send the datagram to")
	}
	host, service, err := net.SplitHostPort(addr.String())
	if err != nil {
		return netip.AddrPort{}, err
	}
	port, err := strconv.ParseUint(service, 10, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	family := "ip"
	if local := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr(); local.Is4() || local.Is4In6() {
		family = "ip4"
	} else if c.network == "udp6" {
		family = "ip6"
	}
	ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
	defer cancel()
	ips, err := c.resolver.LookupNetIP(ctx, family, host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	// The order of the resolver, but IPv4 first for a socket of both families, as net.ResolveUDPAddr.
	ip := ips[0]
	if i := slices.IndexFunc(ips, func(ip netip.Addr) bool { return ip.Unmap().Is4() }); i >= 0 {
		ip = ips[i]
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)), nil
}
