package capture

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/lib/live"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
)

// ttPlan is a plan of the default rules, told by its text.
type ttPlan string

func (p ttPlan) Key() string                      { return string(p) }
func (p ttPlan) Decide() ([]rule.Rule, rule.Sets) { return nil, nil }

// ttWayOut carries the flows to one end of a pipe, and sends the other to out.
func ttWayOut(out chan<- net.Conn) func(context.Context) (Flows, error) {
	return func(context.Context) (Flows, error) {
		return Flows{
			Dialer: ttDialerFunc(func(context.Context, string, string) (net.Conn, error) {
				near, far := net.Pipe()
				out <- far
				return near, nil
			}),
			Direct: &net.Dialer{}, DirectUDP: &net.ListenConfig{},
		}, nil
	}
}

type ttDialerFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (f ttDialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

// ttRun runs a capture that opens with plan "a" and carries by way "a", and returns what it serves its flows with. Its
// updates fail with *failed.
func ttRun(test *testing.T, carry func(context.Context) (Flows, error), failed *error) (*Live[ttPlan], Options) {
	test.Helper()
	common := Common{Carry: carry, CarryKey: "a", Fake: &FakePool{}}
	c := NewLive(ttPlan("a"), common)
	ctx, cancel := context.WithCancel(context.Background())
	served, done := make(chan Options, 1), make(chan error, 1)
	go func() {
		done <- Run(ctx, KindTUN, common, ttPlan("a"), c, func(opts Options, hooks Hooks[ttPlan]) error {
			hooks.Started(func(context.Context, ttPlan) error { return *failed })
			hooks.Up("tt")
			served <- opts
			<-ctx.Done()
			return ctx.Err()
		})
	}()
	test.Cleanup(func() {
		cancel()
		ttWithin(test, done, "the capture to stop")
	})
	return c, ttWithin(test, served, "the capture to come up")
}

// ttCarried has handler carry a TCP flow and returns the end of its client, that of its target and its end.
func ttCarried(test *testing.T, opts Options, out <-chan net.Conn) (client, target net.Conn, done <-chan struct{}) {
	test.Helper()
	client, conn := net.Pipe()
	flow := ttNewFlow("tcp", "192.0.2.1:80")
	flow.conn = conn
	_, done = ttServeFlow(test, Handler(opts), flow)
	target = ttWithin(test, out, "the flow to be dialled")
	test.Cleanup(func() { client.Close(); target.Close() })
	return client, target, done
}

func ttPasses(test *testing.T, client, target net.Conn) {
	test.Helper()
	go client.Write([]byte("x"))
	target.SetReadDeadline(time.Now().Add(ttWait))
	if n, err := target.Read(make([]byte, 1)); n != 1 {
		test.Fatalf("read %d, %v of the flow", n, err)
	}
}

// TestALiveCaptureCarriesTheFlowsToComeAnotherWay has the flow of before go on, and the next go the new way.
func TestALiveCaptureCarriesTheFlowsToComeAnotherWay(test *testing.T) {
	var failed error
	first, second := make(chan net.Conn, 1), make(chan net.Conn, 1)
	c, opts := ttRun(test, ttWayOut(first), &failed)
	client, target, _ := ttCarried(test, opts, first)
	apply := func(next Next[ttPlan]) {
		test.Helper()
		if ok, err := c.Apply(test.Context(), next); !ok || err != nil {
			test.Fatalf("Apply = %v, %v", ok, err)
		}
	}
	apply(Next[ttPlan]{Plan: "a", CarryKey: "b", Carry: ttWayOut(second)})
	ttPasses(test, client, target)
	nextClient, nextTarget, _ := ttCarried(test, opts, second)
	ttPasses(test, nextClient, nextTarget)
	ttPasses(test, client, target)
}

// TestALiveCaptureThatCannotTakeAChangeGoesOnAsBefore fails to build how the flows are to be carried, and to take a plan.
func TestALiveCaptureThatCannotTakeAChangeGoesOnAsBefore(test *testing.T) {
	var failed error
	out, other := make(chan net.Conn, 1), make(chan net.Conn, 1)
	c, opts := ttRun(test, ttWayOut(out), &failed)
	refused := errors.New("tt: refused")
	none := func(context.Context) (Flows, error) { return Flows{}, refused }
	if ok, err := c.Apply(test.Context(), Next[ttPlan]{Plan: "b", CarryKey: "b", Carry: none}); ok || !errors.Is(err, refused) {
		test.Fatalf("Apply = %v, %v; want %v", ok, err, refused)
	}
	ttCarried(test, opts, out)
	failed = refused
	if ok, err := c.Apply(test.Context(), Next[ttPlan]{Plan: "b", CarryKey: "b", Carry: ttWayOut(other)}); ok || !errors.Is(err, refused) {
		test.Fatalf("Apply = %v, %v; want %v", ok, err, refused)
	}
	ttCarried(test, opts, out)
}

// TestADNSSessionOfBeforeEndsSoon has a client that asks from one socket get another session, answered as the new
// settings tell, while the other UDP sessions go on.
func TestADNSSessionOfBeforeEndsSoon(test *testing.T) {
	var failed error
	blocks := func(context.Context) (Flows, error) {
		return Flows{Dialer: ttPipeDialer{}, ListenConfig: &net.ListenConfig{}, Direct: ttPipeDialer{}, DirectUDP: &net.ListenConfig{}}, nil
	}
	c, opts := ttRun(test, blocks, &failed)
	open := func(target string) <-chan struct{} {
		flow := ttNewFlow("udp", target)
		flow.query, flow.accepted = testutil.DNSQuery(), make(chan net.Conn, 1)
		_, done := ttServeFlow(test, Handler(opts), flow)
		ttWithin(test, flow.accepted, "the session to "+target)
		return done
	}
	asks, other := open("127.0.0.1:53"), open("127.0.0.1:54")
	if ok, err := c.Apply(test.Context(), Next[ttPlan]{Plan: "a", CarryKey: "b", Carry: blocks}); !ok || err != nil {
		test.Fatalf("Apply = %v, %v", ok, err)
	}
	select {
	case <-asks:
	case <-time.After(lastAnswers + ttWait):
		test.Fatal("the DNS session goes on")
	}
	select {
	case <-other:
		test.Fatal("the other session ended with it")
	default:
	}
}

// ttRoutedPlan is a plan of a capture that takes what goes to its routes.
type ttRoutedPlan struct {
	ttPlan
	routes string
}

func (p ttRoutedPlan) Routes() netset.Prefixes {
	return netset.PrefixesOf(netip.MustParsePrefix(p.routes))
}

// TestAFlowWhoseRouteIsGoneEnds has a plan leave out where a flow goes to: its packets come no longer.
func TestAFlowWhoseRouteIsGoneEnds(test *testing.T) {
	c := &carriers{slot: live.New[*carrier](test.Context(), nil), flows: map[*served]struct{}{}}
	next, _ := c.slot.Build(func(ctx context.Context) (*carrier, error) {
		return &carrier{handler: netflow.HandlerFunc(func(ctx context.Context, _ netflow.Flow) { <-ctx.Done() }), asking: ctx}, nil
	})
	next.Take(false)
	handler := c.serving(true, func(c *carrier) netflow.Handler { return c.handler })
	_, gone := ttServeFlow(test, handler, ttNewFlow("tcp", "192.0.2.1:80"))
	_, stays := ttServeFlow(test, handler, ttNewFlow("tcp", "198.51.100.1:80"))
	testutil.Eventually(test, ttWait, "the flows to be served", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.flows) == 2
	})
	c.abandon(ttRoutedPlan{routes: "0.0.0.0/0"}.Routes(), ttRoutedPlan{routes: "198.51.100.0/24"}.Routes())
	ttWithin(test, gone, "the flow whose route is gone to end")
	select {
	case <-stays:
		test.Fatal("the other flow ended with it")
	default:
	}
}
