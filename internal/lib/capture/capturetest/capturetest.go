// Package capturetest holds fakes of what the captures open, a TUN and the packet filter, for the tests that run them.
package capturetest

import (
	"context"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/netflow"
	systproxy "github.com/wzshiming/tproxy"
	systun "github.com/wzshiming/tun"
)

// Interface is that of every TUN of a TUNOpener.
const Interface = "utun9"

// TUNOpener opens fake TUNs, recording its calls: it fails with Err, or opens a testutil.Device named Interface.
type TUNOpener struct {
	Err error
	// Failures, unless 0, is how many opens fail with Err before they succeed.
	Failures int32
	calls    atomic.Int32
	mu       sync.Mutex
	requests []systun.Config
	devices  []*testutil.Device
}

// Open is a tun.Options.Open.
func (opener *TUNOpener) Open(ctx context.Context, cfg systun.Config) (*systun.Device, error) {
	opener.mu.Lock()
	opener.requests = append(opener.requests, cfg)
	opener.mu.Unlock()
	calls := opener.calls.Add(1)
	if opener.Err != nil && (opener.Failures == 0 || calls <= opener.Failures) {
		return nil, opener.Err
	}
	device := testutil.NewDevice(Interface)
	opener.mu.Lock()
	opener.devices = append(opener.devices, device)
	opener.mu.Unlock()
	return &systun.Device{Device: device, Interface: Interface}, nil
}

// Calls is how often a TUN was opened, those that failed included.
func (opener *TUNOpener) Calls() int { return int(opener.calls.Load()) }

// Device is the device of the open call at index that succeeded.
func (opener *TUNOpener) Device(index int) *testutil.Device {
	opener.mu.Lock()
	defer opener.mu.Unlock()
	return opener.devices[index]
}

// Request is the Config of the open call at index.
func (opener *TUNOpener) Request(index int) systun.Config {
	opener.mu.Lock()
	defer opener.mu.Unlock()
	return opener.requests[index]
}

// Reconfigurer stands in for systun.Device.Reconfigure, recording the configs it is given and failing with Err.
type Reconfigurer struct {
	Err     error
	mu      sync.Mutex
	configs []systun.Config
}

// Reconfigure is a tun.Options.Reconfigure.
func (fake *Reconfigurer) Reconfigure(ctx context.Context, dev *systun.Device, cfg systun.Config) ([]string, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	fake.configs = append(fake.configs, cfg)
	return nil, fake.Err
}

// Calls are the configs given so far.
func (fake *Reconfigurer) Calls() []systun.Config {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	return slices.Clone(fake.configs)
}

// Backend is what the captures of a TProxy run on.
const Backend = "tt-pf"

// TProxy stands in for the packet filter: a capture.TProxy by a capture.DirectTProxy whose captures open nothing and
// serve until their ctx ends, and which records the sockets it opens out of the capture.
type TProxy struct {
	// Err fails every start, UpdateErr every update, and Denied every start for want of privileges.
	Err, UpdateErr error
	Denied         bool
	// Served, unless nil, is sent the options of each start.
	Served chan capture.TProxyOptions

	mu sync.Mutex
	// requests and updates are the configs given.
	requests, updates []systproxy.Config
	runs, listens     int
	dialed            []string

	once   sync.Once
	direct *capture.DirectTProxy
}

func (fake *TProxy) open(ctx context.Context, cfg systproxy.Config) (*systproxy.Capture, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.Err != nil {
		return nil, fake.Err
	}
	return &systproxy.Capture{Backend: Backend}, nil
}

// Escape implements capture.TProxy.
func (fake *TProxy) Escape() capture.Escape { return fake.tproxy().Escape() }

// Start implements capture.TProxy.
func (fake *TProxy) Start(ctx context.Context, opts capture.TProxyOptions) (capture.TProxyCapture, error) {
	if fake.Served != nil {
		fake.Served <- opts
	}
	fake.mu.Lock()
	fake.runs++
	fake.requests = append(fake.requests, opts.Config)
	denied := fake.Denied
	fake.mu.Unlock()
	if denied {
		return nil, capture.ErrDenied
	}
	capture, err := fake.tproxy().Start(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &recordedCapture{TProxyCapture: capture, fake: fake}, nil
}

// recordedCapture records the configs its updates are given, once they are applied.
type recordedCapture struct {
	capture.TProxyCapture
	fake *TProxy
}

func (c *recordedCapture) Update(ctx context.Context, cfg systproxy.Config) error {
	if err := c.TProxyCapture.Update(ctx, cfg); err != nil {
		return err
	}
	c.fake.mu.Lock()
	defer c.fake.mu.Unlock()
	c.fake.updates = append(c.fake.updates, cfg)
	return nil
}

func (fake *TProxy) tproxy() *capture.DirectTProxy {
	fake.once.Do(func() { fake.direct = fake.newDirect() })
	return fake.direct
}

func (fake *TProxy) newDirect() *capture.DirectTProxy {
	return &capture.DirectTProxy{
		Open: fake.open,
		Serve: func(ctx context.Context, _ *systproxy.Capture, _ netflow.Handler, _ systproxy.Options) error {
			<-ctx.Done()
			return ctx.Err()
		},
		Change: fake.update,
		Dialer: &net.Dialer{Control: func(network, address string, _ syscall.RawConn) error {
			fake.mu.Lock()
			fake.dialed = append(fake.dialed, address)
			fake.mu.Unlock()
			return nil
		}},
		PacketListener: netflow.ListenPacketFunc(func(ctx context.Context, network, address string) (net.PacketConn, error) {
			fake.mu.Lock()
			fake.listens++
			fake.mu.Unlock()
			var lc net.ListenConfig
			return lc.ListenPacket(ctx, network, address)
		}),
	}
}

func (fake *TProxy) update(ctx context.Context, _ *systproxy.Capture, cfg systproxy.Config) error {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	return fake.UpdateErr
}

// Updated are the configs of the updates the capture took.
func (fake *TProxy) Updated() []systproxy.Config {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	return slices.Clone(fake.updates)
}

// Request is the config of the start at index.
func (fake *TProxy) Request(index int) systproxy.Config {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	return fake.requests[index]
}

// Counts tells how many starts, dials and packet sockets out of the capture there were.
func (fake *TProxy) Counts() (runs, dialed, listens int) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	return fake.runs, len(fake.dialed), fake.listens
}
