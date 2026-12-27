package engine

import (
	"context"
	"net"

	"github.com/wzshiming/bored/internal/admin/metrics"
	"github.com/wzshiming/bored/internal/forwards"
	"github.com/wzshiming/bored/internal/lib/dial"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/lib/listen"
	"github.com/wzshiming/bored/internal/lib/live"
	"github.com/wzshiming/bored/internal/lib/log"
	"github.com/wzshiming/bored/internal/proxies"
	"github.com/wzshiming/bored/internal/ways"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/netflow"
)

// listener is a proxy or a forward that runs. It listens as long as its rule listens in the same place, while a reload
// replaces what serves the connections it accepts and how what they ask for is dialled, each by itself: a connection goes on
// as it was served, and each dial goes out as the rule tells by then.
type listener struct {
	servers *live.Slot[func(net.Conn)]
	exits   *live.Slot[exit]
	// serves and leaves are the fingerprints of what it holds.
	serves, leaves string
	// dialer dials by the exit of the moment, sniffing what the routes need.
	dialer bridge.Dialer
}

// exit is how what the clients of a proxy or a forward ask for is dialled.
type exit struct {
	// dialer is counted, and packets are.
	dialer  bridge.Dialer
	packets netflow.PacketListener
	// sniffs tells the connections that are sniffed before they are dialled, nil for none.
	sniffs func(ctx context.Context, network, address string) bool
}

// startListener builds the listener and the way of r, a proxy or a forward, and serves it.
func (s *assembly) startListener(r rule) func(context.Context, *entry.Reporter) (func() error, error) {
	return func(ctx context.Context, reporter *entry.Reporter) (func() error, error) {
		counted := s.metrics.Rule(r.Name)
		open, err := listen.New(ctx, listen.Options{Address: r.Listen, Virtual: &s.virtual, Hops: r.Hops, Base: s.base, Wrap: counted.HopWrapper(metrics.Listen)})
		if err != nil {
			return nil, err
		}
		l := &listener{servers: live.New[func(net.Conn)](ctx, nil), exits: live.New[exit](ctx, nil)}
		// What a client of the listener sends first is sniffed where the routes need it, as a captured flow is.
		l.dialer = ways.Sniffing(l, l.sniffs)
		if err := l.take(s, r); err != nil {
			return nil, err
		}
		s.listeners[r.Name] = l
		return func() error { return listen.ServeConns(ctx, open, counted.WrapListener, l.serve, reporter.Report) }, nil
	}
}

// updateListener has the listener of r that runs take what changed of how r serves and dials. One a server listens for
// does not escape a capture that is turned on: ok is false for it, to listen anew.
func (s *assembly) updateListener(r rule) func(context.Context) (ok bool, err error) {
	return func(context.Context) (bool, error) {
		l := s.listeners[r.Name]
		if l == nil || s.exposed && len(r.Hops) != 0 {
			return false, nil
		}
		serves, leaves := l.serves, l.leaves
		if err := l.take(s, r); err != nil {
			return false, err
		}
		if serves != l.serves || leaves != l.leaves {
			log.Info("Listener updated", "rule", r.Name)
		}
		return true, nil
	}
}

// take has l serve and dial as r, of s, tells, which changes nothing when it fails. What it holds already goes on, but for
// when what goes through it does not escape a capture that is turned on: its connections then end.
func (l *listener) take(s *assembly, r rule) error {
	serves, leaves := s.serves(r), s.leaves(r)
	var (
		server *live.Next[func(net.Conn)]
		way    *live.Next[exit]
		err    error
	)
	if leaves != l.leaves {
		if way, err = l.exits.Build(func(ctx context.Context) (exit, error) { return s.exit(ctx, r) }); err != nil {
			return err
		}
	}
	if serves != l.serves || s.exposed {
		if server, err = l.servers.Build(func(ctx context.Context) (func(net.Conn), error) { return s.server(ctx, r, l) }); err != nil {
			if way != nil {
				way.Drop()
			}
			return err
		}
	}
	if way != nil {
		way.Take(s.exposed)
	}
	if server != nil {
		server.Take(s.exposed)
	}
	l.serves, l.leaves = serves, leaves
	return nil
}

// exit is how what the clients of r ask for is dialled, until ctx ends.
func (s *assembly) exit(ctx context.Context, r rule) (exit, error) {
	counted := s.metrics.Rule(r.Name)
	way := counted.Of(r.counted())
	dialer, err := s.dialer(ctx, r, way, true)
	if err != nil {
		return exit{}, err
	}
	dialer = way.WrapDialer(dialer)
	return exit{
		dialer:  dialer,
		packets: s.packets(r, dialer, counted, len(s.facts.NoProxy) != 0),
		sniffs:  ways.SniffsDial(r.Way.Routes, s.env(), s.fake.Load),
	}, nil
}

// server is what serves each connection l accepts for r, until ctx ends.
func (s *assembly) server(ctx context.Context, r rule, l *listener) (func(net.Conn), error) {
	if r.Kind == entry.KindForward {
		return forwards.New(ctx, r.Target, l.dialer)
	}
	var packets netflow.PacketListener
	if s.conf.UDP.Mode != "" {
		packets = l
	}
	return proxies.New(ctx, r.Protocols, l.dialer, packets)
}

// serve serves conn as l serves by now, until it is done, or l stops or no longer serves it.
func (l *listener) serve(conn net.Conn) {
	serve, ctx, done := l.servers.Use()
	defer done()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	serve(conn)
}

// DialContext dials by the exit of the moment.
func (l *listener) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	exit, _, done := l.exits.Use()
	// What it dials lasts without it: a hop goes on until it carries nothing.
	defer done()
	return exit.dialer.DialContext(ctx, network, address)
}

// ListenPacket opens the socket of a UDP session, which dials by the exit of the moment as long as it lasts.
func (l *listener) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	exit, _, done := l.exits.Use()
	conn, err := exit.packets.ListenPacket(ctx, network, address)
	if err != nil {
		done()
		return nil, err
	}
	return dial.HoldPacketConn(conn, done), nil
}

func (l *listener) sniffs(ctx context.Context, network, address string) bool {
	exit, _, done := l.exits.Use()
	defer done()
	return exit.sniffs != nil && exit.sniffs(ctx, network, address)
}
