package capture

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/wzshiming/bored/internal/lib/live"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
)

// Plan is what a reload has a capture change of its device or its packet filter while it runs, such as its rules. The rest
// of those settings restarts it.
type Plan interface {
	// Key tells two plans apart.
	Key() string
	// Decide are the rules, and the sets they name, the capture decides its flows by.
	Decide() ([]rule.Rule, rule.Sets)
}

// Routed is a Plan of a capture that takes what goes to its Routes alone, established or not.
type Routed interface{ Routes() netset.Prefixes }

// Next is what a reload has a capture that runs take.
type Next[P Plan] struct {
	Plan P
	// Carry is how it is to carry the flows to come, those of before going on as they were, and CarryKey tells two of them apart.
	Carry    func(ctx context.Context) (Flows, error)
	CarryKey string
}

// Live is a capture, as far as a reload changes it in place.
type Live[P Plan] struct {
	mu sync.Mutex
	// plan and carry are the keys of what the capture holds.
	plan, carry string
	// take, once the capture is up, has it take the plan of a Next, how that carries the flows, or both.
	take func(ctx context.Context, next Next[P], plan, carry bool) error
}

// NewLive returns the capture that is to open with plan and with common.
func NewLive[P Plan](plan P, common Common) *Live[P] {
	return &Live[P]{plan: plan.Key(), carry: common.CarryKey}
}

// up has take take what the reloads to come change, until down.
func (c *Live[P]) up(take func(ctx context.Context, next Next[P], plan, carry bool) error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.take = take
}

// down tells that the capture stopped.
func (c *Live[P]) down() { c.up(nil) }

// Apply has the capture take next, as far as it differs from what it holds. ok is false when the capture cannot: it is not
// up, or taking it failed with err, after which the capture holds what it held before, or for a TUN part of the plan.
func (c *Live[P]) Apply(ctx context.Context, next Next[P]) (ok bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	plan, carry := c.plan != next.Plan.Key(), c.carry != next.CarryKey
	if !plan && !carry {
		return true, nil
	}
	if c.take == nil {
		return false, nil
	}
	if err := c.take(ctx, next, plan, carry); err != nil {
		return false, err
	}
	c.plan, c.carry = next.Plan.Key(), next.CarryKey
	return true, nil
}

// carrier serves the flows of a capture as its Flows of one time tell.
type carrier struct {
	options Options
	// handler serves the flows the capture takes, and direct those a TUN lets through.
	handler, direct netflow.Handler
	fake            *liveFakeIP
	// asking ends the DNS sessions, some time after another carrier took the place of this one: a client that keeps
	// asking from one socket would otherwise never be answered as the new one tells.
	asking context.Context
	refuse context.CancelFunc
}

// lastAnswers is how long the DNS sessions of a carrier outlive it, for the queries under way to be answered.
const lastAnswers = 2 * time.Second

// leave ends the DNS sessions of c soon.
func (c *carrier) leave() { time.AfterFunc(lastAnswers, c.refuse) }

// carriers are those of a capture, of which the one of the moment serves each flow that comes.
type carriers struct {
	slot *live.Slot[*carrier]

	mu sync.Mutex
	// flows are those that are served, each with what ends it.
	flows map[*served]struct{}
}

// served is a flow to target that end ends.
type served struct {
	target netip.Addr
	end    context.CancelFunc
}

// serving serves each flow with the handler of returns of the carrier of the moment, until that is cut; answers tells that
// it answers those to port 53.
func (c *carriers) serving(answers bool, of func(*carrier) netflow.Handler) netflow.Handler {
	return netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		carrier, until, done := c.slot.Use()
		defer done()
		if answers && f.Target().Port() == 53 {
			until = carrier.asking
		}
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(until, cancel)
		defer stop()
		flow := &served{target: f.Target().Addr().Unmap(), end: cancel}
		c.mu.Lock()
		c.flows[flow] = struct{}{}
		c.mu.Unlock()
		defer func() {
			c.mu.Lock()
			delete(c.flows, flow)
			c.mu.Unlock()
		}()
		of(carrier).ServeFlow(ctx, f)
	})
}

// abandon ends the flows to the addresses of before that are none of next, whose packets come no longer.
func (c *carriers) abandon(before, next netset.Prefixes) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for flow := range c.flows {
		if before.Contains(flow.target) && !next.Contains(flow.target) {
			flow.end()
		}
	}
}

// moment is the carrier of the moment.
func (c *carriers) moment() *carrier {
	carrier, _, done := c.slot.Use()
	defer done()
	return carrier
}
