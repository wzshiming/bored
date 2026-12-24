package capture

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/dns/resolver"
	"github.com/wzshiming/netflow/addrport"
	"github.com/wzshiming/netflow/handler/dns"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/netflow/rule"
)

// TestFakePoolOutlivesTheCapture checks that a capture that starts after another stopped, as TPROXY turned on in place
// of the TUN, serves the same pool, whose addresses a client may still hold, until the ranges change or the pool closes.
func TestFakePoolOutlivesTheCapture(test *testing.T) {
	ranges := []netip.Prefix{netip.MustParsePrefix("198.19.0.0/16")}
	open := func(p *FakePool, kind Kind) *liveFakeIP {
		test.Helper()
		f, err := p.open(kind, nil, nil)
		if err != nil {
			test.Fatal(err)
		}
		return f
	}
	p := &FakePool{}
	p.Configure(ranges, nil)
	tun := open(p, KindTUN)
	pool := tun.pool
	p.close(tun)
	if p.Load() != pool {
		test.Fatal("the dialers leave the addresses of the pool kept for the next capture as they are")
	}
	tproxy := open(p, KindTPROXY)
	if tproxy.pool != pool {
		test.Fatal("the capture that started next serves another pool: the addresses clients hold reach other domains")
	}
	// Both side by side, then the TPROXY capture alone.
	p.close(open(p, KindTUN))
	if p.tun != nil {
		test.Fatalf("the TUN that stopped is still held: %v", p.tun)
	}
	p.close(tproxy)

	// So does one that starts after fake IP was turned off, for the addresses clients hold, until they are due.
	p.Linger = 50 * time.Millisecond
	p.Configure(nil, nil)
	if f := open(p, KindTUN); f == nil || f.pool != pool {
		test.Fatal("the capture that started once fake IP was off does not serve the addresses of before")
	} else {
		p.close(f)
	}
	testutil.Eventually(test, ttWait, "the pool to be dropped", func() bool { return p.Load() == nil })
	if f := open(p, KindTUN); f != nil {
		test.Fatalf("a capture opened a pool, that of before %v, with fake IP off", f.pool == pool)
	}
}

// TestFakeIPTurnedOnAsItsAddressesAreDueGivesThemAgain turns fake IP on again once the addresses of before are due, before
// the captures were told: they are given again, as the captures, whose ranges are the same, hold the pool still.
func TestFakeIPTurnedOnAsItsAddressesAreDueGivesThemAgain(test *testing.T) {
	ranges := []netip.Prefix{netip.MustParsePrefix("198.19.0.0/16")}
	expired := make(chan struct{}, 10)
	p := &FakePool{Linger: 20 * time.Millisecond, Expired: func() {
		select {
		case expired <- struct{}{}:
		default:
		}
	}}
	defer p.Close()
	p.Configure(ranges, nil)
	f, err := p.open(KindTUN, nil, nil)
	if err != nil {
		test.Fatal(err)
	}
	was := ttHeldAddress(test, p)
	p.Configure(nil, nil)
	ttWithin(test, expired, "the addresses to be due")
	if served, _ := p.Configure(ranges, nil); !slices.Equal(served, ranges) || p.Load() != f.pool || ttHeldAddress(test, p) != was {
		test.Fatalf("the captures take %v with the pool %v, want that of before", served, p.Load())
	}
}

// TestFakePoolOfOtherRanges has a capture that opens with other ranges leave that of before its own pool.
func TestFakePoolOfOtherRanges(test *testing.T) {
	p := &FakePool{}
	p.Configure([]netip.Prefix{netip.MustParsePrefix("198.19.0.0/16")}, nil)
	before, err := p.open(KindTUN, nil, nil)
	if err != nil {
		test.Fatal(err)
	}
	p.Configure([]netip.Prefix{netip.MustParsePrefix("10.200.0.0/16")}, nil)
	after, err := p.open(KindTPROXY, nil, nil)
	if err != nil {
		test.Fatal(err)
	}
	if before.pool == after.pool || p.Load() != after.pool {
		test.Fatal("the capture of other ranges took the pool of before")
	}
	if after.next() != nil {
		test.Fatal("the TUN of another pool decides the flows of this one")
	}
	p.close(before)
	if p.Load() != after.pool {
		test.Fatal("the capture of before took the pool with it")
	}
}

// TestFakePoolLetsTheTUNDecideNext has the flows the TPROXY capture lets through decided by the rules of the TUN beside
// it, as an update changes them, while that runs.
func TestFakePoolLetsTheTUNDecideNext(test *testing.T) {
	p := &FakePool{}
	p.Configure([]netip.Prefix{netip.MustParsePrefix("198.19.0.0/16")}, nil)
	tproxy, err := p.open(KindTPROXY, testutil.Rules(test, "pass"), nil)
	if err != nil {
		test.Fatal(err)
	}
	if tproxy.next() != nil {
		test.Fatal("the rules of a TUN without one")
	}
	tun, err := p.open(KindTUN, testutil.Rules(test, "tcp"), nil)
	if err != nil {
		test.Fatal(err)
	}
	traffic := rule.Traffic{Network: rule.UDP, Dst: netip.MustParseAddrPort("198.19.0.5:443"), Domain: "example.com"}
	if _, ok := tproxy.next().First(traffic); ok {
		test.Fatal("the TUN decides UDP, which its rules do not name")
	}
	tun.set(testutil.Rules(test, "udp"), nil)
	if _, ok := tproxy.next().First(traffic); !ok {
		test.Fatal("the rules of the TUN are those of before the update")
	}
	p.close(tun)
	if tproxy.next() != nil {
		test.Fatal("the rules of a TUN that stopped")
	}
}

// ttHeldAddress is the address p gives a.example, as the first query asks for.
func ttHeldAddress(test *testing.T, p *FakePool) netip.Addr {
	test.Helper()
	resolver := ttAnswering(p.Load(), dns.ResolverFunc(func(context.Context, *dns.Query) ([]byte, error) { return nil, nil }))
	reply := ttFakeReply(test, resolver)
	if len(reply) != 1 {
		test.Fatalf("a.example is answered with %v, want one fake address", reply)
	}
	return reply[0]
}

// ttFakeReply are the addresses resolver answers a.example with, none when it leaves that to the servers.
func ttFakeReply(test *testing.T, r dns.Resolver) []netip.Addr {
	test.Helper()
	query, err := resolver.NewQuery(1, "a.example", dnsmessage.TypeA)
	if err != nil {
		test.Fatal(err)
	}
	reply, err := r.Resolve(test.Context(), &dns.Query{Message: query, Server: "192.0.2.53:53"})
	if err != nil {
		test.Fatal(err)
	}
	if reply == nil {
		return nil
	}
	addrs, _, err := resolver.Addresses(reply, dnsmessage.TypeA)
	if err != nil {
		test.Fatal(err)
	}
	return addrs
}

// TestFakeIPTurnedOffServesTheAddressesItGave turns fake IP off, or to other ranges, while a capture runs: the domains get no
// such address any more, those that have one keep it until none used it for a while, and the captures are told.
func TestFakeIPTurnedOffServesTheAddressesItGave(test *testing.T) {
	first, second := netip.MustParsePrefix("198.19.0.0/16"), netip.MustParsePrefix("10.200.0.0/16")
	for _, scenario := range []struct {
		name   string
		wanted []netip.Prefix
		// served are the ranges until the addresses expire, and gives the one of those given.
		served []netip.Prefix
	}{
		{name: "off", served: []netip.Prefix{first}},
		{name: "other ranges", wanted: []netip.Prefix{second}, served: []netip.Prefix{second, first}},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			expired := make(chan struct{}, 1)
			p := &FakePool{Linger: 100 * time.Millisecond, Expired: func() { expired <- struct{}{} }}
			defer p.Close()
			p.Configure([]netip.Prefix{first}, nil)
			capture, err := p.open(KindTUN, nil, nil)
			if err != nil {
				test.Fatal(err)
			}
			defer p.close(capture)
			held, free := ttHeldAddress(test, p), first.Addr().Next().Next().Next()
			answers := ttAnswering(p.Load(), dns.ResolverFunc(func(context.Context, *dns.Query) ([]byte, error) { return nil, nil }))
			done := p.Load().Use(held)

			served, err := p.Configure(scenario.wanted, nil)
			if err != nil || !slices.Equal(served, scenario.served) {
				test.Fatalf("the captures take %v, %v; want %v", served, err, scenario.served)
			}
			if got := ttFakeReply(test, answers); got != nil {
				test.Fatalf("a.example is still answered with %v", got)
			}
			if domain, ok := p.Load().Domain(held); !ok || domain != "a.example" || !p.Load().Contains(held) {
				test.Fatalf("%s is of %q, %v; want of a.example still", held, domain, ok)
			}
			if p.Load().Contains(free) {
				test.Fatalf("%s, which no domain holds, is still taken for a fake address", free)
			}
			// What goes on over it keeps it.
			time.Sleep(3 * p.Linger)
			if !p.Load().Contains(held) {
				test.Fatal("the address is gone while a flow to it goes on")
			}
			done()
			select {
			case <-expired:
			case <-time.After(ttWait):
				test.Fatal("the address is never let go of")
			}
			if served, _ := p.Configure(scenario.wanted, nil); p.Load().Contains(held) || !slices.Equal(served, scenario.wanted) {
				test.Fatalf("the captures take %v once nothing used the addresses of before, want %v", served, scenario.wanted)
			}
		})
	}
}

// TestFakeIPTurnedOnAgainGivesTheSameAddresses goes from ranges to others and back, each within the time those of before are
// served: a domain has the address it had.
func TestFakeIPTurnedOnAgainGivesTheSameAddresses(test *testing.T) {
	first, second := []netip.Prefix{netip.MustParsePrefix("198.19.0.0/16")}, []netip.Prefix{netip.MustParsePrefix("10.200.0.0/16")}
	p := &FakePool{}
	defer p.Close()
	p.Configure(first, nil)
	capture, err := p.open(KindTUN, nil, nil)
	if err != nil {
		test.Fatal(err)
	}
	defer p.close(capture)
	was := ttHeldAddress(test, p)
	for _, ranges := range [][]netip.Prefix{second, nil, first} {
		p.Configure(ranges, nil)
	}
	if served, _ := p.Configure(first, nil); !slices.Equal(served, slices.Concat(first, second)) {
		test.Fatalf("the captures take %v, want the ranges of both", served)
	}
	if again := ttHeldAddress(test, p); again != was {
		test.Fatalf("a.example has %s, want %s again", again, was)
	}
}

// TestAUDPSessionServesTheFakeAddressesOfTheMoment has the UDP session of a capture go on as fake IP is turned on, and its
// ranges changed there and back: the addresses given meanwhile reach their domain, and are used as long as it goes on.
func TestAUDPSessionServesTheFakeAddressesOfTheMoment(test *testing.T) {
	echo := testutil.UDPEcho(test)
	first, second := []netip.Prefix{netip.MustParsePrefix("198.19.0.0/16")}, []netip.Prefix{netip.MustParsePrefix("10.200.0.0/16")}
	p := &FakePool{Linger: 50 * time.Millisecond}
	defer p.Close()
	listen := FakeIP{Live: p.Load}.packets(&net.ListenConfig{})
	conn, err := listen.ListenPacket(test.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		test.Fatal(err)
	}
	defer conn.Close()
	reaches := func(fake netip.Addr) {
		test.Helper()
		to := net.UDPAddrFromAddrPort(netip.AddrPortFrom(fake, addrport.Of(echo).Port()))
		conn.SetDeadline(time.Now().Add(ttWait))
		if _, err := conn.WriteTo([]byte("x"), to); err != nil {
			test.Fatalf("to %s: %v", to, err)
		}
		if _, from, err := conn.ReadFrom(make([]byte, 8)); err != nil || from.String() != to.String() {
			test.Fatalf("answered by %v, %v; want %s", from, err, to)
		}
	}
	answer := dns.ResolverFunc(func(_ context.Context, q *dns.Query) ([]byte, error) {
		return testutil.DNSReply(map[string][]netip.Addr{"a.example": {netip.MustParseAddr("127.0.0.1")}}, q.Message), nil
	})
	var given []netip.Addr
	for i, ranges := range [][]netip.Prefix{first, second, first} {
		p.Configure(ranges, nil)
		f, err := p.open(KindTUN, nil, nil)
		if err != nil {
			test.Fatal(err)
		}
		defer p.close(f)
		middleware := f.pool.Answering(f.asker, f.servers)(answer)
		f.take()
		if i < 2 {
			given = append(given, ttFakeReply(test, middleware)...)
		}
		for _, fake := range given {
			reaches(fake)
		}
	}
	time.Sleep(4 * p.Linger)
	if !p.Load().Contains(given[1]) {
		test.Fatal("an address the session goes on to use is gone")
	}
	conn.Close()
	testutil.Eventually(test, ttWait, "the address to be let go of", func() bool { return !p.Load().Contains(given[1]) })
}

// TestFakeIPOfTheSameRangesSplitAnotherWayTellsTheCaptures has one pool take the place of two with the same ranges.
func TestFakeIPOfTheSameRangesSplitAnotherWayTellsTheCaptures(test *testing.T) {
	v4, v6 := netip.MustParsePrefix("198.19.0.0/16"), netip.MustParsePrefix("fd00:6a77:7761:1::/64")
	p := &FakePool{}
	defer p.Close()
	p.Configure([]netip.Prefix{v6}, nil)
	f, err := p.open(KindTUN, nil, nil)
	if err != nil {
		test.Fatal(err)
	}
	defer p.close(f)
	split, _ := p.Configure([]netip.Prefix{v4}, nil)
	before, pool := p.Replaced(), p.Load()
	whole, _ := p.Configure([]netip.Prefix{v4, v6}, nil)
	if !slices.Equal(split, whole) || p.Load() == pool {
		test.Fatalf("the captures take %v and then %v, of the same pool %v", split, whole, p.Load() == pool)
	}
	if p.Replaced() == before {
		test.Fatal("nothing tells the pools apart")
	}
}
