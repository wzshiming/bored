package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/wzshiming/bridge"
)

// State is what the probes go by, as the configuration applied last has it.
type State struct {
	// Ways are the names of the ways there are.
	Ways []string
	// Dialer builds the dialer of the way of a name, one of Ways, until ctx ends: its connections are counted nowhere, and
	// escape a running capture.
	Dialer func(ctx context.Context, way string) (bridge.Dialer, error)
}

// Prober dials the probes, which the downloads are, by the ways of the state it was given last. Its zero value has none
// yet, and dials nothing.
type Prober struct{ state atomic.Pointer[State] }

// Configure has the probes to come go by state.
func (p *Prober) Configure(state State) { p.state.Store(&state) }

// Through returns the transport of the downloads that go by the way called way: each request takes the way as it is then,
// past a running capture. Their traffic is not counted in the statistics.
func (p *Prober) Through(way string) http.RoundTripper { return through{prober: p, way: way} }

type through struct {
	prober *Prober
	way    string
}

func (t through) RoundTrip(request *http.Request) (*http.Response, error) {
	// The way is built for the request, and dropped once its answer is read.
	ctx, cancel := context.WithCancel(request.Context())
	transport, err := t.prober.transport(ctx, t.way)
	if err != nil {
		cancel()
		return nil, err
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		cancel()
		return nil, err
	}
	response.Body = &closing{ReadCloser: response.Body, cancel: sync.OnceFunc(cancel)}
	return response, nil
}

// transport is a transport whose connections go out by way, built for ctx: its chain is dropped once ctx ends, so it keeps
// no connection alive.
func (p *Prober) transport(ctx context.Context, way string) (*http.Transport, error) {
	state := p.state.Load()
	if state == nil {
		return nil, errors.New("no config is applied yet")
	}
	if !slices.Contains(state.Ways, way) {
		return nil, fmt.Errorf("way %q does not exist", way)
	}
	dialer, err := state.Dialer(ctx, way)
	if err != nil {
		return nil, fmt.Errorf("way %s: %w", way, err)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DisableKeepAlives = true
	transport.DialContext = dialer.DialContext
	return transport, nil
}

// closing calls cancel once the body is closed.
type closing struct {
	io.ReadCloser
	cancel func()
}

func (c *closing) Close() error {
	defer c.cancel()
	return c.ReadCloser.Close()
}
