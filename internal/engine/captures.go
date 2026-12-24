package engine

import (
	"context"
	"time"

	"github.com/wzshiming/bored/internal/dns"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/noproxy"
	"github.com/wzshiming/bored/internal/tproxy"
	"github.com/wzshiming/bored/internal/tun"
	"github.com/wzshiming/bored/internal/ways"
)

// startTUN builds the way of r, the TUN, and serves it.
func (s *assembly) startTUN(r rule) func(context.Context, *entry.Reporter) (func() error, error) {
	return func(ctx context.Context, reporter *entry.Reporter) (func() error, error) {
		c := tun.New(tun.Options{Common: s.captured(r, reporter), Plan: s.tunPlan, Open: s.openTUN, Reconfigure: s.reconfigureTUN, Serve: s.serveTUN})
		s.tunCapture = c
		return func() error { return c.Serve(ctx) }, nil
	}
}

// startTPROXY builds the way of r, the TPROXY capture, and serves it.
func (s *assembly) startTPROXY(r rule) func(context.Context, *entry.Reporter) (func() error, error) {
	return func(ctx context.Context, reporter *entry.Reporter) (func() error, error) {
		c := tproxy.New(tproxy.Options{Common: s.captured(r, reporter), Plan: s.tproxyPlan, TProxy: s.tproxy})
		s.tproxyCapture = c
		return func() error { return c.Serve(ctx) }, nil
	}
}

// captured is what the capture of r runs with.
func (s *assembly) captured(r rule, reporter *entry.Reporter) capture.Common {
	return capture.Common{Carry: s.carry(r), CarryKey: s.leaves(r), Fake: &s.fake, Changed: s.escape, Up: reporter.Up}
}

// updateCapture has c, the capture of r that runs, take its plan and how it carries its flows.
func updateCapture[P capture.Plan](s *assembly, r rule, c interface {
	Apply(context.Context, capture.Next[P]) (bool, error)
}, plan P) func(context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		return c.Apply(ctx, capture.Next[P]{Plan: plan, Carry: s.carry(r), CarryKey: s.leaves(r)})
	}
}

// carry is how the capture of r carries what it takes, by the way of r: it answers DNS by the resolver its section names,
// or else by the default one.
func (s *assembly) carry(r rule) func(context.Context) (capture.Flows, error) {
	return func(ctx context.Context) (capture.Flows, error) {
		counted := s.metrics.Rule(r.Name)
		way := counted.Of(r.counted())
		dialer, err := s.dialer(ctx, r, way, true)
		if err != nil {
			return capture.Flows{}, err
		}
		dialer = way.WrapDialer(dialer)
		answers, err := s.resolvers.ForCapture(ctx, s.captureResolver(r), r.WayName)
		if err != nil {
			return capture.Flows{}, err
		}
		flows := capture.Flows{
			Dialer:       dialer,
			ListenConfig: s.packets(r, dialer, counted, noproxy.MatchesCaptured(s.facts.NoProxy)),
			Direct:       s.base,
			DirectUDP:    s.base.Packets,
			UDPIdle:      time.Duration(s.conf.UDP.Idle),
			Answers:      &answers,
			Sniff:        ways.SniffsFlow(r.Way.Routes, s.env(), s.fake.Load),
			IP:           s.conf.IP,
			WrapConn:     counted.WrapConn,
			DNSReply:     s.metrics.RecordDNS,
		}
		return flows, nil
	}
}

// captureResolver is the name of the resolver the capture of r answers DNS by, empty for none.
func (s *assembly) captureResolver(r rule) string {
	if r.Kind == entry.KindTPROXY {
		return dns.CaptureResolver(s.conf.DNS, s.conf.TPROXY.DNS)
	}
	return dns.CaptureResolver(s.conf.DNS, s.conf.TUN.DNS)
}
