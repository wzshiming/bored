package proxies

import (
	"net/url"

	"github.com/wzshiming/bored/config"
)

// ServedProtocols are the protocols p serves, with the shared credentials filled in; the slices of p are left as they are.
func ServedProtocols(p config.Proxy) []config.Protocol {
	protocols := p.Protocols
	if len(protocols) == 0 {
		protocols = make([]config.Protocol, 0, len(config.DefaultProtocols)+1)
		for _, typ := range config.DefaultProtocols {
			protocols = append(protocols, config.Protocol{Type: typ})
		}
		if p.Cipher != "" {
			protocols = append(protocols, config.Protocol{Type: config.ProtocolShadowsocks})
		}
	}
	served := make([]config.Protocol, len(protocols))
	for index, protocol := range protocols {
		if protocol.Username == "" {
			protocol.Username = p.Username
		}
		if protocol.Password == "" {
			protocol.Password = p.Password
		}
		if protocol.Type == config.ProtocolShadowsocks && protocol.Cipher == "" {
			protocol.Cipher = p.Cipher
		}
		served[index] = protocol
	}
	return served
}

// User is the proxy URL userinfo: cipher:password for ss, username only for socks4, nil when unauthenticated.
func User(p config.Protocol) *url.Userinfo {
	switch {
	case p.Type == config.ProtocolShadowsocks:
		if p.Cipher == "" {
			return nil
		}
		return url.UserPassword(p.Cipher, p.Password)
	case p.Username == "":
		return nil
	case p.Password == "" || p.Type == config.ProtocolSOCKS4:
		return url.User(p.Username)
	}
	return url.UserPassword(p.Username, p.Password)
}
