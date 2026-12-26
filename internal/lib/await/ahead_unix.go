//go:build unix

package await

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/wzshiming/netflow/addrport"
	"github.com/wzshiming/netflow/datagram"
	"golang.org/x/sys/unix"
)

// held is a datagram read ahead, or the error of the read.
type held struct {
	buffer *[datagram.Max]byte
	size   int
	err    error
}

// aheadConn is a UDP socket whose WaitRead reads ahead, see Ahead.
type aheadConn struct {
	*net.UDPConn
	raw syscall.RawConn
	// try is tryRead, kept so that a wait allocates no func.
	try func(fd uintptr) bool
	// peer is what the socket is connected to, unmapped, nil for nothing.
	peer atomic.Pointer[netip.AddrPort]

	// mu guards the datagram held and its source; ready tells that there is one, or an error.
	mu     sync.Mutex
	ready  bool
	held   held
	source netip.AddrPort
}

func newAhead(socket *net.UDPConn) net.PacketConn {
	raw, err := socket.SyscallConn()
	if err != nil {
		return nil
	}
	c := &aheadConn{UDPConn: socket, raw: raw}
	c.try = c.tryRead
	return c
}

// Connect connects the socket to peer on macOS, see the func Connect; one that cannot be goes on unconnected.
func (c *aheadConn) Connect(peer netip.AddrPort) {
	if runtime.GOOS == "darwin" {
		c.connect(peer)
	}
}

func (c *aheadConn) connect(peer netip.AddrPort) {
	var err error
	if controlErr := c.raw.Control(func(fd uintptr) {
		var local unix.Sockaddr
		if local, err = unix.Getsockname(int(fd)); err != nil {
			return
		}
		var to unix.Sockaddr
		if _, ok := local.(*unix.SockaddrInet6); ok {
			to = &unix.SockaddrInet6{Port: int(peer.Port()), Addr: peer.Addr().As16()}
		} else if peer.Addr().Unmap().Is4() {
			to = &unix.SockaddrInet4{Port: int(peer.Port()), Addr: peer.Addr().Unmap().As4()}
		}
		if to == nil || peer.Addr().Zone() != "" {
			err = unix.EAFNOSUPPORT
			return
		}
		err = unix.Connect(int(fd), to)
	}); controlErr == nil && err == nil {
		peer = addrport.Unmap(peer)
		c.peer.Store(&peer)
	}
}

// refused tells whether err is of a datagram the peer refused before, which only a connected socket is told of: it is
// lost, as it is without a word on any other.
func (c *aheadConn) refused(err error) bool {
	return c.peer.Load() != nil && errors.Is(err, unix.ECONNREFUSED)
}

// sourceOf is the source of a datagram that a read tells is from source: macOS tells [::] for the peer of a socket of
// both families that is connected to an IPv4 address.
func (c *aheadConn) sourceOf(source netip.AddrPort) netip.AddrPort {
	if source.Addr().IsUnspecified() {
		if peer := c.peer.Load(); peer != nil {
			return *peer
		}
	}
	return source
}

// WaitRead waits until a read would not block or would fail.
func (c *aheadConn) WaitRead() error { return c.raw.Read(c.try) }

// tryRead reads a datagram of fd unless one is held, and tells whether one is then, or an error.
func (c *aheadConn) tryRead(fd uintptr) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready {
		return true
	}
	buffer := datagram.Get()
	for {
		n, source, err := receive(fd, buffer[:])
		switch err {
		case nil:
			c.ready, c.held, c.source = true, held{buffer: buffer, size: n}, c.sourceOf(source)
			return true
		case unix.EINTR:
			continue
		}
		if c.refused(err) {
			continue
		}
		datagram.Put(buffer)
		if err == unix.EAGAIN {
			return false
		}
		c.ready, c.held = true, held{err: err}
		return true
	}
}

// ipv6 is addr, of the interface zone tells unless it is 0, as a *net.UDPConn tells the source of a datagram.
func ipv6(addr [16]byte, zone uint32) netip.Addr {
	ip := netip.AddrFrom16(addr)
	if zone == 0 {
		return ip
	}
	if ifi, err := net.InterfaceByIndex(int(zone)); err == nil {
		return ip.WithZone(ifi.Name)
	}
	return ip.WithZone(strconv.FormatUint(uint64(zone), 10))
}

// ReadFromAddrPort reads the datagram held, or else the next one of the socket; see package addrport.
func (c *aheadConn) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	c.mu.Lock()
	if !c.ready {
		c.mu.Unlock()
		for {
			n, source, err := c.UDPConn.ReadFromUDPAddrPort(p)
			if !c.refused(err) {
				if err == nil {
					source = c.sourceOf(source)
				}
				return n, source, err
			}
		}
	}
	next, source := c.held, c.source
	c.ready, c.held, c.source = false, held{}, netip.AddrPort{}
	c.mu.Unlock()
	if err := next.err; err != nil {
		return 0, netip.AddrPort{}, &net.OpError{Op: "read", Net: "udp", Source: c.LocalAddr(), Err: os.NewSyscallError("recvfrom", err)}
	}
	n := copy(p, next.buffer[:next.size])
	datagram.Put(next.buffer)
	return n, source, nil
}

func (c *aheadConn) ReadFromUDPAddrPort(p []byte) (int, netip.AddrPort, error) {
	return c.ReadFromAddrPort(p)
}

func (c *aheadConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, source, err := c.ReadFromAddrPort(p)
	if err != nil {
		return n, nil, err
	}
	return n, net.UDPAddrFromAddrPort(source), nil
}

// WriteToAddrPort writes as WriteToUDPAddrPort does; see package addrport.
func (c *aheadConn) WriteToAddrPort(p []byte, addr netip.AddrPort) (int, error) {
	if peer := c.peer.Load(); peer == nil || addrport.Unmap(addr) != *peer {
		return c.UDPConn.WriteToUDPAddrPort(p, addr)
	}
	n, err := c.UDPConn.Write(p)
	if c.refused(err) {
		// The error is of a datagram before, and p was not sent.
		if n, err = c.UDPConn.Write(p); c.refused(err) {
			return len(p), nil
		}
	}
	return n, err
}

func (c *aheadConn) WriteToUDPAddrPort(p []byte, addr netip.AddrPort) (int, error) {
	return c.WriteToAddrPort(p, addr)
}

func (c *aheadConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if to, ok := addr.(*net.UDPAddr); ok && to != nil && c.peer.Load() != nil {
		return c.WriteToAddrPort(p, to.AddrPort())
	}
	return c.UDPConn.WriteTo(p, addr)
}
