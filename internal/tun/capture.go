package tun

import (
	"context"

	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/log"
	systun "github.com/wzshiming/tun"
)

// Options configure a Capture.
type Options struct {
	capture.Common
	// Plan is what the TUN opens with.
	Plan Plan
	// Open opens the device; nil means capture.OpenTUN, which needs administrator privileges for it.
	Open func(context.Context, systun.Config) (*systun.Device, error)
	// Reconfigure changes the routes of the open device; nil means (*systun.Device).Reconfigure.
	Reconfigure func(context.Context, *systun.Device, systun.Config) ([]string, error)
	// Serve serves the device until its ctx ends; nil means capture.Serve.
	Serve func(context.Context, capture.Options) error
}

// Capture is a TUN.
type Capture struct {
	*capture.Live[Plan]
	options Options
}

// New returns a TUN that is yet to open, see Capture.Serve.
func New(options Options) *Capture {
	if options.Open == nil {
		options.Open = capture.OpenTUN
	}
	if options.Serve == nil {
		options.Serve = capture.Serve
	}
	return &Capture{Live: capture.NewLive(options.Plan, options.Common), options: options}
}

// Serve opens the TUN and serves it until ctx ends; the error explains an earlier stop. Once it is up, Apply has it
// take what a reload changes in place.
func (c *Capture) Serve(ctx context.Context) error {
	o := c.options
	return capture.Run(ctx, capture.KindTUN, o.Common, o.Plan, c.Live, func(opts capture.Options, hooks capture.Hooks[Plan]) error {
		opts.Config, opts.Stack = o.Plan.Device, o.Plan.Stack
		opts.Rules, opts.Sets = o.Plan.Rules, o.Plan.Sets
		opts.Open = o.Open
		opts.Reconfigure = o.Reconfigure
		opts.Started = func(c *capture.Capture) {
			hooks.Started(func(ctx context.Context, plan Plan) error {
				warnings, err := c.Update(ctx, plan.Device, plan.Rules, plan.Sets)
				for _, warning := range warnings {
					log.Warn(warning)
				}
				return err
			})
		}
		opts.Up = func(dev *systun.Device) {
			for _, warning := range dev.Warnings {
				log.Warn(warning)
			}
			hooks.Up(dev.Interface)
		}
		return o.Serve(ctx, opts)
	})
}
