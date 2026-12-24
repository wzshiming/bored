package capture

import (
	"context"
	"net"
	"net/netip"
	"syscall"

	"github.com/wzshiming/netflow/netset"
	tproxybypass "github.com/wzshiming/tproxy/bypass"
	tunbypass "github.com/wzshiming/tun/bypass"
)

// Sockets opens the runtime's own sockets while the TPROXY capture runs: out of the capture of Mark and, to the routes of
// the TUN that runs beside it, off the TUN: a socket to a destination they hold is bound to the interface of the default
// route as well as marked. While there are none, the sockets are those of package bypass of tproxy.
type Sockets struct {
	mark tproxybypass.Mark
	// routes returns the routes of the TUN, none while it does not run.
	routes func() netset.Prefixes
	// bind binds a socket to destination address to the interface of the default route when the routes hold it.
	bind func(network, address string, c syscall.RawConn) error
}

// NewSockets returns the sockets of a capture of mark beside a TUN of routes, as they are at each dial; nil means none.
func NewSockets(mark tproxybypass.Mark, routes func() netset.Prefixes) *Sockets {
	if routes == nil {
		routes = func() netset.Prefixes { return netset.Prefixes{} }
	}
	return &Sockets{mark: mark, routes: routes, bind: tunbypass.NewDialer(routes).Control}
}

// DialContext dials address on network out of the capture, and off the TUN when its routes hold the destination.
func (s *Sockets) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if s.routes().IsEmpty() {
		return (&tproxybypass.Dialer{Mark: s.mark}).DialContext(ctx, network, address)
	}
	return dialMarked(ctx, s.mark, s.dialer(s.mark), network, address)
}

// dialer is the dialer of the sockets that are marked with mark and bound off the TUN, names resolved the same way.
func (s *Sockets) dialer(mark tproxybypass.Mark) net.Dialer {
	control := func(network, address string, c syscall.RawConn) error {
		if err := mark.Control(network, address, c); err != nil {
			return err
		}
		return s.bind(network, address, c)
	}
	d := net.Dialer{Control: control}
	resolve := net.Dialer{Control: control}
	d.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		// The address is the one of a DNS server, never a name.
		return dialMarked(ctx, mark, resolve, network, address)
	}}
	return d
}

// ListenPacket opens a UDP socket out of the capture, as ListenPacketTo does for no destination.
func (s *Sockets) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return s.ListenPacketTo(ctx, network, address, "")
}

// ListenPacketTo opens a UDP socket out of the capture for datagrams to destination, the first datagram of a session
// of the runtime's: while the TUN runs, bound off the TUN as well when the routes of the TUN hold destination, and for
// "udp" in the family of destination, IPv4 for a name or none.
func (s *Sockets) ListenPacketTo(ctx context.Context, network, address, destination string) (net.PacketConn, error) {
	mark := s.mark
	if s.routes().IsEmpty() {
		return (&tproxybypass.ListenConfig{Mark: mark}).ListenPacket(ctx, network, address)
	}
	switch network {
	case "udp", "udp4", "udp6":
	default:
		return nil, &net.OpError{Op: "listen", Net: network, Err: net.UnknownNetworkError(network)}
	}
	network, dst := listenFamily(network, destination)
	lc := net.ListenConfig{Control: func(network, address string, rc syscall.RawConn) error {
		if err := mark.Control(network, address, rc); err != nil {
			return err
		}
		if dst == "" {
			return nil
		}
		return s.bind(network, dst, rc)
	}}
	return listenMarked(ctx, mark, lc, network, address)
}

// listenFamily returns the network a UDP socket for datagrams to destination opens on, "udp" taking the family of
// destination, IPv4 for a name or none, and destination as the address the bind of the socket checks, "" for a name
// or none.
func listenFamily(network, destination string) (string, string) {
	addrPort, err := netip.ParseAddrPort(destination)
	if err != nil {
		if network == "udp" {
			network = "udp4"
		}
		return network, ""
	}
	ip := addrPort.Addr().Unmap()
	if network == "udp" {
		network = "udp6"
		if ip.Is4() {
			network = "udp4"
		}
	}
	return network, netip.AddrPortFrom(ip, addrPort.Port()).String()
}
