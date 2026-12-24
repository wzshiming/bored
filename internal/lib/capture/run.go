package capture

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns/hosts"
	"github.com/wzshiming/bored/internal/lib/live"
	"github.com/wzshiming/bored/internal/lib/log"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/handler/dns"
)

// Kind is which capture one is, as the log and the errors name it.
type Kind string

// The captures.
const (
	KindTUN    Kind = "TUN"
	KindTPROXY Kind = "TPROXY"
)

// Flows are how a capture carries the flows it takes.
type Flows struct {
	// Dialer and ListenConfig carry the captured TCP and UDP flows by the way of the capture.
	Dialer       netflow.Dialer
	ListenConfig netflow.PacketListener
	// Direct dials from this machine out of the capture, and DirectUDP opens the sockets of the UDP that leaves so: for
	// the DNS servers the rules let through, and the flows a TUN, or the fake addresses, let through.
	Direct    netflow.Dialer
	DirectUDP netflow.PacketListener
	// UDPIdle ends a UDP session after this long without datagrams, see Options.UDPIdle.
	UDPIdle time.Duration
	// Answers, unless nil, are how the captured DNS queries are answered. nil asks the server each was sent to, by the way of the capture.
	Answers *Answers
	// Sniff, unless nil, tells the flows whose client is read before they are dialled, see Options.Sniff.
	Sniff func(ctx context.Context, f netflow.Flow) bool
	// IP is the IP families the captured traffic uses.
	IP config.IP
	// WrapConn and DNSReply, unless nil, are those of Options.
	WrapConn func(net.Conn) net.Conn
	DNSReply func(reply []byte)
}

// Answers are how a capture answers the DNS queries it takes: by the hosts, or else by the servers. The servers the
// rules let through are asked from this machine in any case, see DNS.Direct.
type Answers struct {
	// Servers, Idle and Hosts are those of DNS.
	Servers []dns.Upstream
	Idle    time.Duration
	Hosts   func() hosts.Source
	// Direct asks the servers from this machine, out of the capture. Dialer and ListenConfig then go unused; they carry
	// the queries over TCP and UDP otherwise, nil by the way of the capture.
	Direct       bool
	Dialer       netflow.Dialer
	ListenConfig netflow.PacketListener
}

// Common is what the TUN and the TPROXY capture both run with. The functions but Carry may be nil.
type Common struct {
	// Carry returns how the flows are carried, built until ctx ends; its error is one of opening the capture. CarryKey
	// tells it from that of a reload, see Next.
	Carry    func(ctx context.Context) (Flows, error)
	CarryKey string
	// Fake, unless nil, is the pool of the fake addresses, which both captures share.
	Fake *FakePool
	// Changed is called once the capture came up, stopped or took other rules, or a part of them: each may take a
	// socket of the runtime that was open before.
	Changed func()
	// Up is called once the capture is up, with what it runs on: the interface of the TUN or the backend of TPROXY.
	Up func(on string)
}

// Hooks are what a capture calls back as it comes up.
type Hooks[P Plan] struct {
	// Started has the capture take the plans of the reloads to come with update, until it stops.
	Started func(update func(context.Context, P) error)
	// Up tells what the capture runs on.
	Up func(on string)
}

// Run serves the capture of kind, which opens with plan and takes those of current, with serve, which runs it on the
// options of its flows until ctx ends, calling hooks as it comes up. The error explains an earlier stop, see stopped.
func Run[P Plan](ctx context.Context, kind Kind, common Common, plan P, current *Live[P], serve func(Options, Hooks[P]) error) error {
	call := func(f func()) {
		if f != nil {
			f()
		}
	}
	servers := newLiveDNSDirect(plan.Decide())
	flows := &carriers{slot: live.New(ctx, func(c *carrier) { common.Fake.close(c.fake) }), flows: map[*served]struct{}{}}
	defer flows.slot.Close()
	build := func(carry func(context.Context) (Flows, error), plan P) (*live.Next[*carrier], error) {
		return flows.slot.Build(func(ctx context.Context) (*carrier, error) {
			return newCarrier(ctx, kind, carry, common.Fake, plan, servers)
		})
	}
	first, err := build(common.Carry, plan)
	if err != nil {
		return stopped(kind, false, err)
	}
	first.Take(false)
	flows.moment().fake.take()
	opts := flows.moment().options
	opts.Served = flows.serving(true, func(c *carrier) netflow.Handler { return c.handler })
	opts.Direct = flows.serving(false, func(c *carrier) netflow.Handler { return c.direct })
	held := plan
	up := false
	err = serve(opts, Hooks[P]{
		Started: func(update func(context.Context, P) error) {
			current.up(func(ctx context.Context, next Next[P], replan, carry bool) error {
				// Built before the plan is taken, for one that cannot be to change nothing, and used after, once the
				// capture takes what it is for.
				var carrier *live.Next[*carrier]
				if carry {
					var err error
					if carrier, err = build(next.Carry, next.Plan); err != nil {
						return err
					}
				}
				before := flows.moment()
				if replan {
					// Before the routes are gone, for the clients to be told.
					if was, ok := any(held).(Routed); ok {
						flows.abandon(was.Routes(), any(next.Plan).(Routed).Routes())
					}
					held = next.Plan
					err := update(ctx, next.Plan)
					// A failed update may have applied a part of the plan.
					call(common.Changed)
					if err != nil {
						if carry {
							carrier.Drop()
						}
						return err
					}
					servers.set(next.Plan.Decide())
					before.fake.set(next.Plan.Decide())
				}
				if carry {
					carrier.Take(false)
					flows.moment().fake.take()
					before.leave()
				}
				log.Info(string(kind) + " updated")
				return nil
			})
		},
		Up: func(on string) {
			up = true
			call(common.Changed)
			log.Info(string(kind)+" up", "on", on)
			if common.Up != nil {
				common.Up(on)
			}
		},
	})
	current.down()
	if up {
		call(common.Changed)
	}
	return stopped(kind, up, err)
}

// newCarrier returns what carries the flows of a capture of kind as carry tells, until ctx ends: those to the addresses of
// fake, which may be nil, are decided by the rules of plan, and the DNS servers of servers asked from this machine.
func newCarrier(ctx context.Context, kind Kind, carry func(context.Context) (Flows, error), fake *FakePool, plan Plan, servers *liveDNSDirect) (*carrier, error) {
	flows, err := carry(ctx)
	if err != nil {
		return nil, err
	}
	c := &carrier{options: flows.options(), direct: DirectHandler(flows.Direct, flows.DirectUDP)}
	if fake != nil {
		rules, sets := plan.Decide()
		if c.fake, err = fake.open(kind, rules, sets); err != nil {
			return nil, err
		}
	}
	c.options.DNS.Direct = servers.match
	c.options.FakeIP = c.fake.options(flows.Direct, flows.DirectUDP)
	if fake != nil {
		c.options.FakeIP.Live = fake.Load
	}
	c.handler = Handler(c.options)
	c.asking, c.refuse = context.WithCancel(ctx)
	return c, nil
}

// options are the options f gives a capture.
func (f Flows) options() Options {
	opts := Options{
		Dialer:       f.Dialer,
		ListenConfig: f.ListenConfig,
		UDPIdle:      f.UDPIdle,
		DNS:          DNS{DirectDialer: f.Direct, DirectListenConfig: f.DirectUDP},
		Sniff:        f.Sniff,
		NoIPv4:       !f.IP.IPv4.IsEnabled(),
		NoIPv6:       !f.IP.IPv6.IsEnabled(),
		WrapConn:     f.WrapConn,
		DNSReply:     f.DNSReply,
	}
	if answers := f.Answers; answers != nil {
		opts.DNS.Servers, opts.DNS.Idle, opts.DNS.Hosts = answers.Servers, answers.Idle, answers.Hosts
		opts.DNS.Dialer, opts.DNS.ListenConfig = answers.Dialer, answers.ListenConfig
		if answers.Direct {
			opts.DNS.Dialer, opts.DNS.ListenConfig = f.Direct, f.DirectUDP
		}
	}
	return opts
}

// stopped is err of a capture of kind, after the message that tells what happened and how it goes on: denied for want
// of administrator privileges before the capture came up, failed when it starts again by itself, see Retries,
// unavailable otherwise.
func stopped(kind Kind, up bool, err error) error {
	switch {
	case !up && errors.Is(err, ErrDenied):
		return fmt.Errorf("%s denied; apply the config again to retry: %w", kind, err)
	case Retries(err):
		return fmt.Errorf("%s failed; retrying: %w", kind, err)
	}
	return fmt.Errorf("%s unavailable; apply the config again to retry: %w", kind, err)
}

// Retries tells whether a capture that failed with err starts again by itself: not for want of administrator
// privileges, which trying again would only ask for once more, nor where this system cannot capture.
func Retries(err error) bool {
	return !errors.Is(err, ErrDenied) && !errors.Is(err, errors.ErrUnsupported)
}
