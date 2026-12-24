package dns

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns/resolver"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/netflow"

	dnsflow "github.com/wzshiming/netflow/handler/dns"
)

// Transport is what carries the queries of a resolver to its servers: Dialer over TCP and TLS, and over UDP what
// ListenConfig, which may be nil, opens no socket for.
type Transport struct {
	Dialer       bridge.Dialer
	ListenConfig netflow.PacketListener
}

// Options are what Resolvers ask by.
type Options struct {
	// Direct carries the queries that go from this machine.
	Direct Transport
	// Way builds the way called name as the queries of the resolver called resolver take it, until ctx ends. That way
	// resolves nothing by its own dns.
	Way func(ctx context.Context, resolver, name string) (Transport, error)
	// Hosts are the hosts that answer before the servers.
	Hosts *LiveHosts
}

// Resolvers are the resolvers of a configuration, by name, as they are asked.
type Resolvers struct {
	resolvers []config.Resolver
	options   Options
}

// NewResolvers returns the resolvers of c, which Check checked.
func NewResolvers(c config.DNS, options Options) Resolvers {
	return Resolvers{resolvers: c.Resolvers, options: options}
}

// goesThrough tells whether the queries of r go by the way called way that resolves by it: those of a resolver that neither
// asks from this machine nor names another way.
func goesThrough(r config.Resolver, way string) bool {
	return !r.Direct && (r.ForwardWay == "" || r.ForwardWay == way)
}

// ForWay returns the resolver called name as the way called way resolves the domains it dials by, until ctx ends; nil when
// there is none. Its queries go from this machine when it is direct; by the way it names, see Options.Way; or else through
// chain, the way itself before it resolves anything, through the hops the connections it resolves for leave by. shared
// tells that they do not go through chain, so that whatever leaves by the same way can take the resolver. No resolver
// resolves the hosts of the servers, which the way resolves as it resolves those of its hops.
func (rs Resolvers) ForWay(ctx context.Context, name, way string, chain bridge.Dialer) (by *resolver.Resolver, shared bool, err error) {
	r, ok := value.Find(rs.resolvers, name)
	if !ok {
		return nil, false, nil
	}
	transport := Transport{Dialer: chain}
	if !goesThrough(r, way) {
		if transport, err = rs.transport(ctx, r); err != nil {
			return nil, false, err
		}
	}
	return resolver.New(ctx, resolver.Options{
		Servers: upstreamsOf(r), Idle: time.Duration(r.Idle), Hosts: rs.options.Hosts.Of(name),
		Dialer: transport.Dialer, ListenConfig: transport.ListenConfig,
	}), !goesThrough(r, way), nil
}

// ForCapture tells how the queries of a capture that goes out by the way called way are answered by the resolver called
// name, until ctx ends: over that way unless the resolver is asked by another, or from this machine. Without a resolver of
// that name, as for "", no server is named, and each query goes to the server it was sent to.
func (rs Resolvers) ForCapture(ctx context.Context, name, way string) (capture.Answers, error) {
	r := value.Get(rs.resolvers, name)
	answers := capture.Answers{Servers: upstreamsOf(r), Idle: time.Duration(r.Idle), Direct: r.Direct, Hosts: rs.options.Hosts.Of(name)}
	if r.Direct || goesThrough(r, way) {
		return answers, nil
	}
	transport, err := rs.transport(ctx, r)
	if err != nil {
		return capture.Answers{}, err
	}
	answers.Dialer, answers.ListenConfig = transport.Dialer, transport.ListenConfig
	return answers, nil
}

// transport carries the queries of r from this machine or by the way it names.
func (rs Resolvers) transport(ctx context.Context, r config.Resolver) (Transport, error) {
	if r.Direct {
		return rs.options.Direct, nil
	}
	transport, err := rs.options.Way(ctx, r.Name, r.ForwardWay)
	if err != nil {
		return Transport{}, fmt.Errorf("resolver %q: way %q: %w", r.Name, r.ForwardWay, err)
	}
	return transport, nil
}

// upstreamsOf are the servers of r as they are asked, see upstreamOf.
func upstreamsOf(r config.Resolver) []dnsflow.Upstream {
	var servers []dnsflow.Upstream
	for _, server := range ParsedServers(r) {
		servers = append(servers, upstreamOf(server))
	}
	return servers
}

// upstreamOf is server as it is asked: over TCP unless its protocol says UDP or TLS, and over
// TLS with its certificate verified for its ServerName, or else for the host of its address.
func upstreamOf(server Server) dnsflow.Upstream {
	switch server.Protocol {
	case ProtocolUDP:
		return dnsflow.Upstream{Network: "udp", Address: server.Address}
	case ProtocolTLS:
		name := server.ServerName
		if name == "" {
			name, _, _ = net.SplitHostPort(server.Address)
		}
		return dnsflow.Upstream{Network: "tcp", Address: server.Address, TLS: true, ServerName: name}
	}
	return dnsflow.Upstream{Network: "tcp", Address: server.Address}
}

// Fingerprint is what an entry that resolves or answers by the resolver called name folds in its own, "" when there is
// none: the resolver and its way, which way tells by its name, a change of either of which rebuilds what asks it. The hosts
// are left out: they change in what runs, see LiveHosts.
func Fingerprint(c config.DNS, name string, way func(name string) string) string {
	r, ok := value.Find(c.Resolvers, name)
	if !ok {
		return ""
	}
	r.Hosts, r.HostsFiles, r.SystemHosts = nil, nil, false
	text, _ := json.Marshal(struct {
		Resolver config.Resolver
		Way      string
	}{r, way(r.ForwardWay)})
	return string(text)
}
