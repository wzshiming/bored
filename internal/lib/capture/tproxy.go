package capture

import (
	"context"
	"errors"
	"net"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/tproxy"
)

// ErrDenied reports that a capture could not open for want of administrator privileges, which trying again does not
// give: this process has none.
var ErrDenied = errors.New("administrator privileges denied")

// Denied returns err as an ErrDenied that says what err does; both match with errors.Is.
func Denied(err error) error { return deniedError{err} }

type deniedError struct{ error }

func (e deniedError) Unwrap() []error { return []error{e.error, ErrDenied} }

// TProxyOptions configure TProxy.Start.
type TProxyOptions struct {
	// Config is the capture to open.
	Config tproxy.Config
	// Up, unless nil, is called once with the backend of the capture once it is open.
	Up func(backend string)
	// Log, unless nil, is called with each line the capture logs.
	Log func(line string)
	// Flows handle the captured flows as for a TUN; the fields only Serve reads are unused, see Handler.
	Flows Options
}

// TProxy opens the packet filter capture of TPROXY, one at a time: DirectTProxy, or a fake of the tests.
type TProxy interface {
	// Start opens the capture and returns it once it is open, serving its flows with Handler(opts.Flows) until ctx
	// ends or the capture stops. The error wraps ErrDenied for want of administrator privileges.
	// A machine that cannot tell where a datagram was sent, as a Linux kernel without nf_conntrack_netlink, still
	// captures TCP and the UDP of single ports, DNS among them.
	Start(ctx context.Context, opts TProxyOptions) (TProxyCapture, error)
	// Escape opens the runtime's own sockets out of the capture.
	Escape() Escape
}

// TProxyCapture is an open capture of a TProxy.
type TProxyCapture interface {
	// Update replaces the rules and the sets of the capture with those of cfg, the flows they still capture going on;
	// the capture keeps those of before when it fails.
	Update(ctx context.Context, cfg tproxy.Config) error
	// Wait waits for the capture to stop and its rules to be gone, and returns why: the error of the ctx of Start once that
	// ended.
	Wait() error
}

// Escape opens the runtime's own sockets: out of the capture and off the TUN, as Sockets does, while a capture is up, and
// directly otherwise.
type Escape interface {
	netflow.Dialer
	netflow.PacketListener
	// ListenPacketTo is ListenPacket for datagrams to destination, an address or a name and its port, or "" for none.
	ListenPacketTo(ctx context.Context, network, address, destination string) (net.PacketConn, error)
	// Relayed reports whether the sockets are opened out of a capture.
	Relayed() bool
}
