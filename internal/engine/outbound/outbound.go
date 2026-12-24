package outbound

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"time"

	"github.com/wzshiming/bored/internal/dns/fakeip"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/bridge/chain"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/addrport"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/permuteproxy"
	"github.com/wzshiming/tun/bypass"
)

// localNetwork reaches the networks of this machine by name, as cmd runs the commands of cmd: and nc: hops.
var localNetwork = chain.Local

// DialTimeout bounds each dial of tcp or udp from this machine, the first hop of a way: a target or a hop that drops
// the SYN would otherwise keep the dial for as long as the system tries, over two minutes on Linux, for each retry.
// The dialers of a Base use ctx for the dial alone, so the conn outlives it.
const DialTimeout = 15 * time.Second

// Base is what the first hop of every way is dialled from, and the targets no way leads to: it dials tcp and udp with a
// dialer of its own, each within DialTimeout, and so opens its udp sockets; stream listens and every other network, such
// as cmd, go to Network.
type Base struct {
	permuteproxy.Network
	// Packets opens the socket of each direct UDP session.
	Packets netflow.PacketListener

	dialer bridge.Dialer
	packet bridge.ListenPacketConfig
}

// New is a base whose sockets are those of dialer and packets.
func New(dialer bridge.Dialer, packets netflow.PacketListener) Base {
	return Base{Network: localNetwork, Packets: packets, dialer: dialer, packet: packets}
}

func (base Base) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6":
		ctx, cancel := context.WithTimeout(ctx, DialTimeout)
		defer cancel()
		return base.dialer.DialContext(ctx, network, address)
	}
	return base.Network.DialContext(ctx, network, address)
}

func (base Base) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	switch network {
	case "udp", "udp4", "udp6":
		return base.packet.ListenPacket(ctx, network, address)
	}
	return base.Network.ListenPacket(ctx, network, address)
}

// Direct is the base while no capture runs; its net.Dialer connects a udp conn to its peer, as chain.Local does not.
func Direct() Base {
	base := New(&net.Dialer{}, directPackets(func() netset.Prefixes { return netset.Prefixes{} }))
	base.packet = localNetwork
	return base
}

// Bypass is the base while a TUN captures the destinations routes returns, as they are at each dial: its dials and its
// sockets escape the TUN.
func Bypass(routes func() netset.Prefixes) Base {
	if !tunSupported {
		return Direct()
	}
	return New(bypassDialer(routes), directPackets(routes))
}

// Split is the base while captures are turned on, whichever run at the moment: its dials and packet sockets go through
// escape while a TPROXY capture is up, whose sockets are marked out of the capture and, to the routes of the TUN, bound off
// it, and are those of bypass, which is Bypass of the routes of the TUN, otherwise. They are added to sockets, for those of
// one capture to go on beside or after another.
func Split(escape Escape, bypass Base, sockets *Sockets) Base {
	split := splitEscape{escape: escape, dialer: bypass.dialer, packet: bypass.Packets, sockets: sockets}
	return New(split, split)
}

// WithFakeIP is base with its dials of tcp and udp to the fake addresses of the pool of the moment dialled to a real
// address of their domain, see fakeip.RealDialer: a program that resolves a name through the capture gets a fake
// address, which this machine, as a proxy client, may then dial.
func (base Base) WithFakeIP(pool func() *fakeip.Pool) Base {
	base.dialer = fakeip.RealDialer(base.dialer, pool)
	return base
}

// tunSupported tells the platforms that can open a TUN, which alone have one to escape.
var tunSupported = runtime.GOOS == "darwin" || runtime.GOOS == "linux" || runtime.GOOS == "windows"

// bypassDialer dials outside the TUN whose routes routes returns as they are at each dial.
func bypassDialer(routes func() netset.Prefixes) bridge.Dialer { return bypass.NewDialer(routes) }

// directPackets gives each UDP session one socket, bound outside the TUN when its first destination is among the routes
// routes returns then.
func directPackets(routes func() netset.Prefixes) netflow.PacketListener {
	return tunPackets{PacketListener: bypass.NewPacketListener(routes), bind: bypass.NewDialer(routes).Control}
}

// tunPackets opens the sockets of a splitEscape, whose first destination is known, itself.
type tunPackets struct {
	netflow.PacketListener
	// bind binds a socket to an address outside the TUN when that takes the address; nil where a socket cannot be bound.
	bind func(network, address string, c syscall.RawConn) error
}

func (p tunPackets) ListenPacketTo(ctx context.Context, network, address, destination string) (net.PacketConn, error) {
	to, err := netip.ParseAddrPort(destination)
	if err != nil {
		return p.PacketListener.ListenPacket(ctx, network, address)
	}
	to = addrport.Unmap(to)
	if network == "udp" {
		network = "udp6"
		if to.Addr().Is4() {
			network = "udp4"
		}
	}
	var lc net.ListenConfig
	if p.bind != nil {
		lc.Control = func(network, _ string, c syscall.RawConn) error { return p.bind(network, to.String(), c) }
	}
	return lc.ListenPacket(ctx, network, address)
}
