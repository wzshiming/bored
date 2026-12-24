package tproxy

import (
	"context"

	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/log"
)

// Options configure a Capture.
type Options struct {
	capture.Common
	// Plan is what the capture opens with.
	Plan Plan
	// TProxy opens the packet filter.
	TProxy capture.TProxy
}

// Capture is a TPROXY capture.
type Capture struct {
	*capture.Live[Plan]
	options Options
}

// New returns a capture that is yet to open, see Capture.Serve.
func New(options Options) *Capture {
	return &Capture{Live: capture.NewLive(options.Plan, options.Common), options: options}
}

// Serve opens the capture and serves it until ctx ends; the error explains an earlier stop. Once it is up, Apply has it
// take what a reload changes in place.
func (c *Capture) Serve(ctx context.Context) error {
	o := c.options
	return capture.Run(ctx, capture.KindTPROXY, o.Common, o.Plan, c.Live, func(flows capture.Options, hooks capture.Hooks[Plan]) error {
		c, err := o.TProxy.Start(ctx, capture.TProxyOptions{
			Config: o.Plan.Config,
			Up:     hooks.Up,
			Log:    func(line string) { log.Info("TPROXY", "log", line) },
			Flows:  flows,
		})
		if err != nil {
			return err
		}
		hooks.Started(func(ctx context.Context, plan Plan) error { return c.Update(ctx, plan.Config) })
		return c.Wait()
	})
}
