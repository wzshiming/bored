package outbound

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"syscall"

	"github.com/wzshiming/netflow/addrport"
	"github.com/wzshiming/netflow/netset"
	tproxybypass "github.com/wzshiming/tproxy/bypass"
	"github.com/wzshiming/tun/bypass"
)

// Escapes tells which captures a socket is to escape.
type Escapes struct {
	// TProxy tells that a TPROXY capture runs, and Routes are the destinations of the TUN, none without one.
	TProxy bool
	Routes netset.Prefixes
}

// Sockets are those open that a Split base opened, so that they go on when another capture takes the place of the one
// they were opened to escape, or runs beside it: each is made to escape that as well. Its zero value has none.
type Sockets struct {
	// Adapt makes the socket of conn, to destination, escape what escapes tells; nil is as this system does.
	Adapt func(conn syscall.Conn, network string, destination netip.AddrPort, escapes Escapes) error

	mu   sync.Mutex
	open map[*socket]struct{}
	// sweepAt is how many there may be before those closed since are let go of.
	sweepAt int
	// escapes are those of the last Escape, and changes counts these.
	escapes Escapes
	changes uint64
	// ends tells that the last Escape closed those that could not.
	ends bool
}

// socket is an open socket to destination, the first one of a packet socket.
type socket struct {
	conn interface {
		syscall.Conn
		Close() error
	}
	network     string
	destination netip.AddrPort
}

// Escape has the sockets open by now, and those that open while it runs, escape what escapes tells. One that cannot is
// closed with end, which is for when the capture took it already, and left as it is otherwise. It returns how many could
// not.
func (s *Sockets) Escape(escapes Escapes, end bool) int {
	s.mu.Lock()
	s.escapes, s.ends = escapes, end
	s.changes++
	open := make([]*socket, 0, len(s.open))
	for socket := range s.open {
		open = append(open, socket)
	}
	s.mu.Unlock()
	failed, adapt := 0, s.adapter()
	for _, socket := range open {
		if s.adapt(adapt, socket, escapes) == nil {
			continue
		}
		failed++
		if end {
			socket.conn.Close()
			s.forget(socket)
		}
	}
	return failed
}

// adaptFunc is a Sockets.Adapt.
type adaptFunc = func(conn syscall.Conn, network string, destination netip.AddrPort, escapes Escapes) error

// adapter is what makes the sockets of one change escape.
func (s *Sockets) adapter() adaptFunc {
	if s.Adapt != nil {
		return s.Adapt
	}
	return adaptSocket(sync.OnceValue(interfaceNames))
}

// adapt makes socket escape what escapes tells with adapt. One that is closed needs nothing.
func (s *Sockets) adapt(adapt adaptFunc, socket *socket, escapes Escapes) error {
	err := adapt(socket.conn, socket.network, socket.destination, escapes)
	if errors.Is(err, net.ErrClosed) {
		s.forget(socket)
		return nil
	}
	return err
}

func (s *Sockets) forget(socket *socket) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.open, socket)
}

// change is how many changes there were, for a socket that is about to open, see add.
func (s *Sockets) change() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.changes
}

// add takes conn, a socket to destination on network that opened after the changes since. The error tells that a capture
// that came up meanwhile took it: it is of no use then. One that is no socket of the system is left alone.
func (s *Sockets) add(conn any, network string, destination netip.AddrPort, since uint64) error {
	opened, ok := conn.(interface {
		syscall.Conn
		Close() error
	})
	if !ok {
		return nil
	}
	added := &socket{conn: opened, network: network, destination: destination}
	s.mu.Lock()
	if len(s.open) >= s.sweepAt {
		for socket := range s.open {
			if isClosed(socket.conn) {
				delete(s.open, socket)
			}
		}
		s.sweepAt = 2*len(s.open) + 64
	}
	if s.open == nil {
		s.open = map[*socket]struct{}{}
	}
	s.open[added] = struct{}{}
	escapes, changed, ends := s.escapes, s.changes != since, s.ends
	s.mu.Unlock()
	if !changed {
		return nil
	}
	// It may have opened to escape what ran before alone.
	err := s.adapt(s.adapter(), added, escapes)
	if err == nil || !ends {
		return nil
	}
	s.forget(added)
	return fmt.Errorf("opened as a capture came up: %w", err)
}

func isClosed(conn syscall.Conn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return true
	}
	return raw.Control(func(uintptr) {}) != nil
}

// adaptSocket is an adaptFunc that marks a socket out of the TPROXY capture, and binds it off the TUN when the routes hold
// its destination: to the interface it leaves by already, which names tells by its address, or else that of the default
// route.
func adaptSocket(names func() map[netip.Addr]string) adaptFunc {
	return func(conn syscall.Conn, network string, destination netip.AddrPort, escapes Escapes) error {
		raw, err := conn.SyscallConn()
		if err != nil {
			return err
		}
		var local netip.AddrPort
		if at, ok := conn.(interface{ LocalAddr() net.Addr }); ok {
			local = addrport.Of(at.LocalAddr())
		}
		network += "4"
		if destination.Addr().Is6() {
			network = network[:len(network)-1] + "6"
		}
		if escapes.TProxy {
			mark := tproxybypass.DefaultMark
			if err := mark.Control(network, destination.String(), raw); err != nil {
				return err
			}
			// There the mark is, for some of the traffic or for all, the port, which a socket has from the start.
			if portMarks && (local.Port() < mark.Ports.First || local.Port() > mark.Ports.Last) {
				return fmt.Errorf("the port %d is none the capture leaves alone", local.Port())
			}
		}
		// One bound already was bound off the TUN, and to bind it again would take another privilege.
		if !escapes.Routes.Contains(destination.Addr()) || isBound(raw) {
			return nil
		}
		routes := func() netset.Prefixes { return escapes.Routes }
		bind := bypass.NewDialer(routes)
		if name := names()[local.Addr()]; name != "" {
			bind = bypass.NewDialerOn(name, routes)
		}
		if bind.Control == nil {
			return errors.ErrUnsupported
		}
		return bind.Control(network, destination.String(), raw)
	}
}

// portMarks tells the systems where the port of a socket is what keeps it out of the TPROXY capture.
const portMarks = runtime.GOOS == "darwin" || runtime.GOOS == "windows"

// interfaceNames are the names of the interfaces by their addresses.
func interfaceNames() map[netip.Addr]string {
	names := map[netip.Addr]string{}
	interfaces, err := net.Interfaces()
	if err != nil {
		return names
	}
	for _, i := range interfaces {
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
				names[prefix.Addr().Unmap()] = i.Name
			}
		}
	}
	return names
}
