package proxies

import (
	"fmt"
	"strings"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/shadowsocks"

	_ "github.com/wzshiming/shadowsocks/init"
)

// Check checks p, named field, by itself; hasWay tells the ways it may name.
func Check(p config.Proxy, field string, hasWay func(name string) bool) error {
	if err := value.CheckListen(field, p.Listen, p.ListenWay, hasWay); err != nil {
		return err
	}
	if err := value.CheckNamed(field+".forward_way", p.ForwardWay, "ways", hasWay); err != nil {
		return err
	}
	if err := checkProtocols(field, p); err != nil {
		return err
	}
	return checkCredentials(field, p)
}

// checkProtocols checks the shared credentials of a proxy and its protocols.
func checkProtocols(prefix string, proxy config.Proxy) error {
	if strings.Contains(proxy.Username, ":") {
		return fmt.Errorf("%s.username %q must not contain \":\"", prefix, proxy.Username)
	}
	if proxy.Cipher != "" && !shadowsocks.IsCipher(proxy.Cipher) {
		return fmt.Errorf("%s.cipher %q is unsupported", prefix, proxy.Cipher)
	}
	types := make(map[string]bool, len(proxy.Protocols))
	for index, protocol := range proxy.Protocols {
		field := fmt.Sprintf("%s.protocols[%d]", prefix, index)
		if err := value.CheckEnum(field, protocol.Type, config.ProtocolHTTP, config.ProtocolSOCKS5, config.ProtocolSOCKS4, config.ProtocolSSH, config.ProtocolShadowsocks); err != nil {
			return err
		}
		if types[protocol.Type] {
			return fmt.Errorf("%s %q is duplicated", field, protocol.Type)
		}
		types[protocol.Type] = true
		if strings.Contains(protocol.Username, ":") {
			return fmt.Errorf("%s.username %q must not contain \":\"", field, protocol.Username)
		}
		if protocol.Cipher != "" && protocol.Type != config.ProtocolShadowsocks {
			return fmt.Errorf("%s.cipher is only used by ss", field)
		}
		if protocol.Cipher != "" && !shadowsocks.IsCipher(protocol.Cipher) {
			return fmt.Errorf("%s.cipher %q is unsupported", field, protocol.Cipher)
		}
	}
	if len(proxy.Protocols) != 0 && proxy.Cipher != "" && !types[config.ProtocolShadowsocks] {
		return fmt.Errorf("%s.cipher is set but protocols has no ss", prefix)
	}
	return nil
}

// checkCredentials checks that every protocol served, with the shared credentials filled in, has what its password
// needs: a cipher for ss, a username for the others. The error names the field the user set.
func checkCredentials(prefix string, proxy config.Proxy) error {
	explicit := len(proxy.Protocols) != 0
	// The shared password may serve ss alone, leaving the other protocols unauthenticated.
	sharedForSS := !explicit && proxy.Cipher != ""
	for _, protocol := range proxy.Protocols {
		if protocol.Type == config.ProtocolShadowsocks && protocol.Password == "" {
			sharedForSS = true
		}
	}
	for index, served := range ServedProtocols(proxy) {
		var raw config.Protocol
		if explicit {
			raw = proxy.Protocols[index]
		}
		field := fmt.Sprintf("%s.protocols[%d]", prefix, index)
		if served.Type == config.ProtocolShadowsocks {
			switch {
			case served.Cipher == "":
				return fmt.Errorf("%s.cipher is empty", field)
			case served.Password != "":
			case raw.Cipher != "":
				return fmt.Errorf("%s.cipher is set but password is empty", field)
			default:
				return fmt.Errorf("%s.cipher is set but password is empty", prefix)
			}
			continue
		}
		switch {
		case served.Password == "" || served.Username != "":
		case raw.Password != "":
			return fmt.Errorf("%s.password is set but username is empty", field)
		case !sharedForSS:
			return fmt.Errorf("%s.password is set but username is empty", prefix)
		}
	}
	return nil
}
