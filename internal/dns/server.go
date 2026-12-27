package dns

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/ip"
)

// parseServers parses each server of a validated list, written as those of config.Resolver.Servers, skipping any that does not
// parse.
func parseServers(texts []string) []Server {
	servers := make([]Server, 0, len(texts))
	for _, text := range texts {
		if server, err := ParseServer(text); err == nil {
			servers = append(servers, server)
		}
	}
	return servers
}

// Server is a server of config.Resolver.Servers.
type Server struct {
	// Address is the host:port dialled.
	Address string
	// Protocol is ProtocolUDP, ProtocolTCP or ProtocolTLS.
	Protocol string
	// ServerName, over TLS, is the name the certificate of the server is verified for and sent as SNI; empty means the
	// host of Address.
	ServerName string
}

// DNS server protocols, the schemes of config.Resolver.Servers, and their default ports.
const (
	ProtocolUDP = "udp"
	ProtocolTCP = "tcp"
	ProtocolTLS = "tls"

	DefaultPort    = "53"
	DefaultTLSPort = "853"
)

// ParseServer parses a server of config.Resolver.Servers.
func ParseServer(server string) (Server, error) {
	if err := checkTrimmed(server); err != nil {
		return Server{}, err
	}
	scheme, rest, found := strings.Cut(server, "://")
	if !found {
		// A server without a scheme is asked over UDP, as udp:// would ask it.
		address, err := serverAddress(server, DefaultPort)
		if err != nil {
			return Server{}, err
		}
		return udpServer(address)
	}
	port := DefaultPort
	switch scheme {
	case ProtocolUDP, ProtocolTCP:
	case ProtocolTLS:
		port = DefaultTLSPort
	default:
		return Server{}, fmt.Errorf("scheme %q is unknown, use %s://, %s:// or %s://", scheme, ProtocolUDP, ProtocolTCP, ProtocolTLS)
	}
	hostPort, query, _ := strings.Cut(rest, "?")
	if strings.ContainsAny(hostPort, "/@#") {
		return Server{}, fmt.Errorf("must be %s://host[:port]", scheme)
	}
	address, err := serverAddress(hostPort, port)
	if err != nil {
		return Server{}, err
	}
	parsed := Server{Address: address, Protocol: scheme}
	if scheme == ProtocolUDP {
		if parsed, err = udpServer(address); err != nil {
			return Server{}, err
		}
	}
	if query == "" {
		return parsed, nil
	}
	values, err := url.ParseQuery(query)
	if err != nil {
		return Server{}, fmt.Errorf("has an invalid query: %w", err)
	}
	for key, value := range values {
		if key != "sni" || scheme != ProtocolTLS {
			return Server{}, fmt.Errorf("has an unknown parameter %q", key)
		}
		if len(value) != 1 || value[0] == "" || strings.TrimSpace(value[0]) != value[0] {
			return Server{}, errors.New("must give sni one name")
		}
		parsed.ServerName = value[0]
	}
	return parsed, nil
}

// udpServer is the server asked over UDP at address, whose host must be an IP: a name would be resolved on this
// machine, by the DNS it serves.
func udpServer(address string) (Server, error) {
	host, _, _ := net.SplitHostPort(address)
	if _, err := netip.ParseAddr(host); err != nil {
		return Server{}, errors.New("is a UDP server, whose host must be an IP: ask a name over tcp:// or tls://")
	}
	return Server{Address: address, Protocol: ProtocolUDP}, nil
}

// checkTrimmed fails when text starts or ends with whitespace, which a server never does.
func checkTrimmed(text string) error {
	if strings.TrimSpace(text) != text {
		return errors.New("must not start or end with whitespace")
	}
	return nil
}

// serverAddress is the host:port of hostPort, which may leave the port out for defaultPort.
func serverAddress(hostPort, defaultPort string) (string, error) {
	const form = "host or host:port"
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil && !strings.HasSuffix(hostPort, ":") {
		// A host alone, an IPv6 one in brackets.
		host, port, err = hostPort, defaultPort, nil
		if inner, bracketed := strings.CutPrefix(hostPort, "["); bracketed {
			var closed bool
			if host, closed = strings.CutSuffix(inner, "]"); !closed || !strings.Contains(host, ":") {
				err = errors.New(form)
			}
		} else if strings.ContainsAny(host, ":[]") {
			err = errors.New(form)
		}
	}
	if err != nil || host == "" {
		return "", fmt.Errorf("must be %s", form)
	}
	if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
		return "", errors.New("port must be a number from 1 to 65535")
	}
	return net.JoinHostPort(host, port), nil
}

// checkServers checks texts, the servers of the field named prefix, as config.Resolver.Servers holds them: each parses,
// given as an IP is of a family ip keeps, and none repeats another.
func checkServers(prefix string, texts []string, families config.IP) error {
	seen := make(map[Server]int, len(texts))
	for i, text := range texts {
		name := fmt.Sprintf("%s[%d]", prefix, i)
		server, err := ParseServer(text)
		if err := checkServer(name, text, server, err, families); err != nil {
			return err
		}
		if first, ok := seen[server]; ok {
			return config.Errorf("%s %q repeats %s[%d]", config.Term(name), text, config.Term(prefix), first)
		}
		seen[server] = i
	}
	return nil
}

// checkServer checks text, a server of the dns settings named name, which parsed to server or failed with err.
func checkServer(name, text string, server Server, err error, families config.IP) error {
	if err != nil {
		return config.Errorf("%s %q %w", config.Term(name), text, err)
	}
	host, _, _ := net.SplitHostPort(server.Address)
	if addr, err := netip.ParseAddr(host); err == nil {
		if family := ip.FamilyOf(addr.Unmap().Is4()); ip.LeavesOut(families, family) {
			return config.Errorf("%s %q is an %s address, the family %s leaves out", config.Term(name), text, family.Name, config.Term(family.Setting))
		}
	}
	return nil
}
