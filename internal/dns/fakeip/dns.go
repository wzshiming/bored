package fakeip

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/bored/internal/dns/dnsname"
	"github.com/wzshiming/bored/internal/dns/resolver"
	"github.com/wzshiming/netflow/handler/dns"
	"golang.org/x/net/dns/dnsmessage"
)

// TTL is the lifetime, in seconds, of the fake addresses in the replies: a client asks again soon, so that an address
// given to another domain once every address is given is not taken for the domain it held.
const TTL = 1

// resolveTimeout bounds how long Resolve waits for the servers when its ctx does not.
const resolveTimeout = 10 * time.Second

// Answering is the middleware of one of the dns.Handlers of asker, whose servers are servers, that answers its queries with
// the addresses of p: the A and AAAA queries of a domain p gives addresses to, see SetFilter, get an address of its
// family, or no record for a family p has no range of, at once with a TTL of TTL; the other queries of such a domain are
// answered by the servers less their addresses, as the ipv4hint and ipv6hint of an HTTPS record, so that the client asks
// for those it gets fake; and a PTR query of an address of p is answered with the domain that holds it, or NXDOMAIN. The
// queries of the other domains and classes go on to the next resolver as they are.
//
// The next resolver asks the servers: Resolve asks it the real addresses of a domain, by the servers asker has by then.
func (p *Pool) Answering(asker *Asker, servers *Servers) dns.Middleware {
	return func(next dns.Resolver) dns.Resolver {
		servers.next.Store(&next)
		return dns.ResolverFunc(func(ctx context.Context, q *dns.Query) ([]byte, error) {
			if ctx.Value(buildingKey{}) != nil {
				return q.Reply(dnsmessage.RCodeNameError)
			}
			question, ok := q.Question()
			if !ok || question.Class != dnsmessage.ClassINET {
				return next.Resolve(ctx, q)
			}
			domain := domainName(question.Name)
			switch question.Type {
			case dnsmessage.TypePTR:
				if addr, ok := dnsname.ReverseAddr(domain); ok && p.Contains(addr) {
					return p.answerPTR(q, question, addr)
				}
				return next.Resolve(ctx, q)
			case dnsmessage.TypeA, dnsmessage.TypeAAAA:
				if !p.fakes(domain) {
					return next.Resolve(ctx, q)
				}
				return p.answer(q, question, domain, asker)
			}
			if !p.fakes(domain) {
				return next.Resolve(ctx, q)
			}
			reply, err := next.Resolve(ctx, q)
			if reply == nil || err != nil {
				return reply, err
			}
			return dns.WithoutAAAA(dns.WithoutA(reply)), nil
		})
	}
}

// buildingKey is the key of the ctx of Building.
type buildingKey struct{}

// Building is ctx for a query the middleware of Answering answers by itself, whatever it asks: one that has its
// dns.Handler build it.
func Building(ctx context.Context) context.Context {
	return context.WithValue(ctx, buildingKey{}, true)
}

// answer answers q, the A or AAAA question of domain, with the fake address of domain of its family, or with no
// record when p has no range of that family, as asker answers it.
func (p *Pool) answer(q *dns.Query, question dnsmessage.Question, domain string, asker *Asker) ([]byte, error) {
	v4 := question.Type == dnsmessage.TypeA
	if v4 && !p.v4.IsValid() || !v4 && !p.v6.IsValid() {
		return q.Reply(dnsmessage.RCodeSuccess)
	}
	addr := p.give(domain, q.Server, asker, v4)
	header := dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET, TTL: TTL}
	if v4 {
		return q.Reply(dnsmessage.RCodeSuccess, dnsmessage.Resource{Header: header, Body: &dnsmessage.AResource{A: addr.As4()}})
	}
	return q.Reply(dnsmessage.RCodeSuccess, dnsmessage.Resource{Header: header, Body: &dnsmessage.AAAAResource{AAAA: addr.As16()}})
}

// answerPTR answers q, the PTR question of addr, an address of p, with the domain that holds addr, or NXDOMAIN.
func (p *Pool) answerPTR(q *dns.Query, question dnsmessage.Question, addr netip.Addr) ([]byte, error) {
	domain, ok := p.Domain(addr)
	if !ok {
		return q.Reply(dnsmessage.RCodeNameError)
	}
	name, err := dnsmessage.NewName(domain + ".")
	if err != nil {
		return q.Reply(dnsmessage.RCodeNameError)
	}
	header := dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET, TTL: TTL}
	return q.Reply(dnsmessage.RCodeSuccess, dnsmessage.Resource{Header: header, Body: &dnsmessage.PTRResource{PTR: name}})
}

// Resolve returns the real addresses of the domain that holds addr, as the servers of what answered its last query answer
// them, through the resolver below the middleware of Answering, which keeps them in its cache: those of the
// family of addr, or else those of the other family. It fails with ErrUnknown for an address no domain holds.
func (p *Pool) Resolve(ctx context.Context, addr netip.Addr) ([]netip.Addr, error) {
	e, ok := p.lookup(addr)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknown, addr)
	}
	servers := p.serversOf(e)
	if servers == nil {
		return nil, fmt.Errorf("fakeip: nothing resolves %s", e.domain)
	}
	next := servers.resolver()
	if next == nil {
		return nil, fmt.Errorf("fakeip: nothing resolves %s yet", e.domain)
	}
	upstreams := servers.Upstreams
	if len(upstreams) == 0 {
		upstreams = []string{e.server}
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, resolveTimeout)
		defer cancel()
	}
	types := []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}
	if !addr.Unmap().Is4() {
		types[0], types[1] = types[1], types[0]
	}
	var errs []error
	for _, typ := range types {
		addrs, err := resolve(ctx, next, e, upstreams, typ)
		if len(addrs) != 0 {
			return addrs, nil
		}
		if err != nil {
			errs = append(errs, err)
		}
		if ctx.Err() != nil {
			break
		}
	}
	if len(errs) == 0 {
		return nil, fmt.Errorf("fakeip: %s has no address", e.domain)
	}
	return nil, fmt.Errorf("fakeip: resolve %s: %w", e.domain, errors.Join(errs...))
}

// serversOf are the servers that resolve e: those of what answered it, or of another asker once that is over; nil for none.
func (p *Pool) serversOf(e entry) *Servers {
	if servers := e.asker.current.Load(); servers != nil {
		return servers
	}
	for _, asker := range p.askers {
		if servers := asker.current.Load(); servers != nil {
			return servers
		}
	}
	return nil
}

// Asker is what answers queries with the addresses of a Pool, as a capture, whose servers may change: a domain is resolved
// by those of the moment, whichever its last query was answered with. Its zero value has none.
type Asker struct{ current atomic.Pointer[Servers] }

// Take has a resolve by servers from now on.
func (a *Asker) Take(servers *Servers) { a.current.Store(servers) }

// Over tells that servers no longer resolve, unless others took their place already.
func (a *Asker) Over(servers *Servers) { a.current.CompareAndSwap(servers, nil) }

// Servers are those a dns.Handler asks.
type Servers struct {
	// Upstreams are the Upstreams of the handler, none for the server each query is sent to.
	Upstreams []string
	// Build has the handler build its Middleware, which it does with its first query, unless it did.
	Build func()

	once sync.Once
	next atomic.Pointer[dns.Resolver]
}

// resolver is what asks the servers below the middleware of Answering; nil when that is not built.
func (s *Servers) resolver() dns.Resolver {
	if s.next.Load() == nil && s.Build != nil {
		s.once.Do(s.Build)
	}
	if next := s.next.Load(); next != nil {
		return *next
	}
	return nil
}

// Resolving resolves domains with resolve to real addresses, for what this process decides by the address of a domain: a
// capture that answers its queries with fake addresses, those of the pool of the moment pool returns, nil for none, has
// them turned back into the real ones the servers of the capture answer.
func Resolving(resolve func(ctx context.Context, domain string) ([]netip.Addr, error), pool func() *Pool) func(ctx context.Context, domain string) ([]netip.Addr, error) {
	return func(ctx context.Context, domain string) ([]netip.Addr, error) {
		addrs, err := resolve(ctx, domain)
		pool := pool()
		if err != nil || pool == nil {
			return addrs, err
		}
		var real []netip.Addr
		for _, addr := range addrs {
			if !pool.Contains(addr) {
				real = append(real, addr)
				continue
			}
			if resolved, err := pool.Resolve(ctx, addr); err == nil {
				real = append(real, resolved...)
			}
		}
		return real, nil
	}
}

// resolve asks r the addresses of typ, A or AAAA, of the domain of e, of its server and of upstreams.
func resolve(ctx context.Context, r dns.Resolver, e entry, upstreams []string, typ dnsmessage.Type) ([]netip.Addr, error) {
	message, err := resolver.NewQuery(uint16(rand.Uint32()), e.domain, typ)
	if err != nil {
		return nil, err
	}
	reply, err := r.Resolve(ctx, &dns.Query{Message: message, Server: e.server, Upstreams: upstreams})
	if err != nil {
		return nil, err
	}
	if reply == nil {
		return nil, errors.New("no reply")
	}
	addrs, rcode, err := resolver.Addresses(reply, typ)
	if err == nil && rcode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("the server answered %s", rcode)
	}
	return addrs, err
}

// domainName is name in lower case without its trailing dot.
func domainName(name dnsmessage.Name) string {
	return strings.TrimSuffix(strings.ToLower(name.String()), ".")
}
