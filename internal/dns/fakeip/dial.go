package fakeip

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/addrport"
)

// DomainDialer dials through d, the address of a dial to a fake address of the pool replaced first: over TCP with its
// domain, which the far side of a way resolves, over UDP with a real address of it, see RealDialer, whose replies come
// from that address. A dial to an address no domain holds fails with ErrUnknown. pool returns the pool of the moment,
// nil for none, which leaves every address as it is.
func DomainDialer(d netflow.Dialer, pool func() *Pool) netflow.Dialer {
	return &domainDialer{dialer: d, pool: pool}
}

// domainDialer is a pointer, as a dialer of a base compares, which a func would not.
type domainDialer struct {
	dialer netflow.Dialer
	pool   func() *Pool
}

func (d *domainDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	p, target, ok := fakeTarget(d.pool, address)
	if !ok {
		return d.dialer.DialContext(ctx, network, address)
	}
	if strings.HasPrefix(network, "udp") {
		return dialReal(ctx, d.dialer, p, network, target)
	}
	domain, ok := p.Domain(target.Addr())
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknown, target.Addr())
	}
	return d.dialer.DialContext(ctx, network, net.JoinHostPort(domain, strconv.Itoa(int(target.Port()))))
}

// RealDialer dials through d, the address of a dial to a fake address of the pool replaced first with a real address
// of its domain, see Pool.Resolve, trying each in turn: for the dials that leave this machine as they are, which no
// domain would leave it by without being resolved here, by DNS that the capture may answer with fake addresses. pool
// is as for DomainDialer.
func RealDialer(d netflow.Dialer, pool func() *Pool) netflow.Dialer {
	return &realDialer{dialer: d, pool: pool}
}

// realDialer is a pointer, as domainDialer.
type realDialer struct {
	dialer netflow.Dialer
	pool   func() *Pool
}

func (d *realDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	p, target, ok := fakeTarget(d.pool, address)
	if !ok {
		return d.dialer.DialContext(ctx, network, address)
	}
	return dialReal(ctx, d.dialer, p, network, target)
}

// fakeTarget returns the pool of the moment and address as an AddrPort, and whether it is a fake address of that pool.
func fakeTarget(pool func() *Pool, address string) (*Pool, netip.AddrPort, bool) {
	p := pool()
	if p == nil {
		return nil, netip.AddrPort{}, false
	}
	target, err := netip.ParseAddrPort(address)
	if err != nil || !p.Contains(target.Addr()) {
		return nil, netip.AddrPort{}, false
	}
	return p, addrport.Unmap(target), true
}

// dialReal dials target, a fake address of p, through d at the real addresses of its domain in turn, until one answers.
func dialReal(ctx context.Context, d netflow.Dialer, p *Pool, network string, target netip.AddrPort) (net.Conn, error) {
	addrs, err := p.Resolve(ctx, target.Addr())
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, addr := range addrs {
		conn, err := d.DialContext(ctx, network, netip.AddrPortFrom(addr, target.Port()).String())
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}

// PacketListener opens its sockets with l, each of which sends the datagrams to a fake address of the pool to a real
// address of its domain, see Pool.Resolve, and has the replies from that address come from the fake one, as its client
// sent them to it. A datagram to an address no domain holds is refused with ErrUnknown. pool returns the Pool of the moment,
// nil for none, at each datagram; what a socket opened with is served by that one as well.
func PacketListener(l netflow.PacketListener, pool func() *Pool) netflow.PacketListener {
	return netflow.ListenPacketFunc(func(ctx context.Context, network, address string) (net.PacketConn, error) {
		conn, err := l.ListenPacket(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &packetConn{PacketConn: conn, ctx: ctx, pool: pool, opened: pool()}, nil
	})
}

// maxTranslations is how many fake addresses a socket of PacketListener holds the real address of: one more forgets
// them all, which the next datagram to each resolves again.
const maxTranslations = 1024

// packetConn is a socket of PacketListener.
type packetConn struct {
	net.PacketConn
	// ctx is that of the socket, which ends with its session.
	ctx  context.Context
	pool func() *Pool
	// opened is the pool it opened with.
	opened *Pool

	// translates tells that a datagram went to a fake address, before which a reply comes from none: the replies of a
	// session that sends to none are read without the lock.
	translates atomic.Bool
	mu         sync.RWMutex
	// real are the real addresses of the fake ones datagrams were sent to, fake the fake addresses of those.
	real map[netip.AddrPort]netip.AddrPort
	fake map[netip.AddrPort]netip.AddrPort
	// uses end the uses of the fake addresses held, see Pool.Use.
	uses   []func()
	closed bool
}

// poolOf is the pool addr is a fake address of, nil for none.
func (c *packetConn) poolOf(addr netip.Addr) *Pool {
	if p := c.pool(); p.Contains(addr) {
		return p
	}
	if c.opened.Contains(addr) {
		return c.opened
	}
	return nil
}

func (c *packetConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.forget()
	c.mu.Unlock()
	return c.PacketConn.Close()
}

// forget lets go of the translations held; c.mu is held.
func (c *packetConn) forget() {
	for _, done := range c.uses {
		done()
	}
	c.uses = nil
	c.real, c.fake = map[netip.AddrPort]netip.AddrPort{}, map[netip.AddrPort]netip.AddrPort{}
}

func (c *packetConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	target := addrport.Of(addr)
	p := c.poolOf(target.Addr())
	if p == nil {
		return c.PacketConn.WriteTo(b, addr)
	}
	real, err := c.realOf(p, target)
	if err != nil {
		return 0, err
	}
	return addrport.WriteTo(c.PacketConn, b, real)
}

func (c *packetConn) WriteToAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	target := addrport.Unmap(addr)
	p := c.poolOf(target.Addr())
	if p == nil {
		return addrport.WriteTo(c.PacketConn, b, addr)
	}
	real, err := c.realOf(p, target)
	if err != nil {
		return 0, err
	}
	return addrport.WriteTo(c.PacketConn, b, real)
}

// TryWriteToAddrPort writes as WriteToAddrPort does, unless that would wait, as the first datagram to a fake address does,
// whose domain is resolved; see addrport.TryWriteTo.
func (c *packetConn) TryWriteToAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	target := addrport.Unmap(addr)
	if c.poolOf(target.Addr()) != nil {
		var ok bool
		if addr, ok = c.lastReal(target); !ok {
			return 0, addrport.ErrWouldBlock
		}
	}
	return addrport.TryWriteTo(c.PacketConn, b, addr)
}

// NetPacketConn is the conn its datagrams go through, see addrport.TryWriteTo and datagram.Waiter.
func (c *packetConn) NetPacketConn() net.PacketConn { return c.PacketConn }

func (c *packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(b)
	if fake, ok := c.fakeOf(addrport.Of(addr)); ok {
		return n, net.UDPAddrFromAddrPort(fake), err
	}
	return n, addr, err
}

func (c *packetConn) ReadFromAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, addr, err := addrport.ReadFrom(c.PacketConn, b)
	if fake, ok := c.fakeOf(addrport.Unmap(addr)); ok {
		return n, fake, err
	}
	return n, addr, err
}

// realOf returns the real address the datagrams to target, a fake address of p, go to: the one it went to before, or the
// first of its domain.
func (c *packetConn) realOf(p *Pool, target netip.AddrPort) (netip.AddrPort, error) {
	real, last := c.lastReal(target)
	if last {
		return real, nil
	}
	if real.IsValid() {
		// Another fake address of the same real one was sent to since: the replies are to this one from now on.
		c.mu.Lock()
		defer c.mu.Unlock()
		c.fake[real] = target
		return real, nil
	}
	addrs, err := p.Resolve(c.ctx, target.Addr())
	if err != nil {
		return netip.AddrPort{}, err
	}
	real = netip.AddrPortFrom(addrs[0].Unmap(), target.Port())
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return netip.AddrPort{}, net.ErrClosed
	}
	if c.real == nil || len(c.real) >= maxTranslations {
		c.forget()
	}
	if _, held := c.real[target]; !held {
		c.uses = append(c.uses, p.Use(target.Addr()))
	}
	c.real[target] = real
	c.fake[real] = target
	c.translates.Store(true)
	return real, nil
}

// lastReal returns the real address the datagrams to target went to before, the zero one if none did, and whether target is
// the last fake address of that real one sent to, which its replies are to come from.
func (c *packetConn) lastReal(target netip.AddrPort) (real netip.AddrPort, last bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	real, ok := c.real[target]
	return real, ok && c.fake[real] == target
}

// fakeOf returns the fake address a datagram from source comes from, and whether it is a real address datagrams to a
// fake one went to.
func (c *packetConn) fakeOf(source netip.AddrPort) (netip.AddrPort, bool) {
	if !c.translates.Load() {
		return netip.AddrPort{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	fake, ok := c.fake[source]
	return fake, ok
}
