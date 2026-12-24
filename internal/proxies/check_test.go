package proxies

import (
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/checktest"
)

// TestCheck covers the proxies: their credentials, protocols and ways.
func TestCheck(t *testing.T) {
	none := func(string) bool { return false }
	check := func(p config.Proxy) error { return Check(p, "proxies[a]", none) }
	// of is proxy at a port of its own.
	of := func(proxy config.Proxy) config.Proxy {
		if proxy.Listen == "" {
			proxy.Listen = "127.0.0.1:1080"
		}
		return proxy
	}
	serving := func(protocols ...config.Protocol) config.Proxy { return of(config.Proxy{Protocols: protocols}) }
	checktest.Run(t, check, []checktest.Case[config.Proxy]{
		{Name: "way_missing", Value: of(config.Proxy{ForwardWay: "w"}), WantError: `proxies[a].forward_way "w" is not one of ways`},
		{
			Name: "password_without_username", Value: of(config.Proxy{Password: "secret"}),
			WantError: "proxies[a].password is set but username is empty",
		},
		{
			Name: "username_with_colon", Value: of(config.Proxy{Username: "us:er", Password: "secret"}),
			WantError: `proxies[a].username "us:er" must not contain ":"`,
		},
		{Name: "username_and_password", Value: of(config.Proxy{Username: "user", Password: "secret"})},
		{Name: "username_only", Value: of(config.Proxy{Username: "user"})},
		{
			Name: "cipher_without_password", Value: of(config.Proxy{Cipher: "aes-256-gcm"}),
			WantError: "proxies[a].cipher is set but password is empty",
		},
		{
			Name: "cipher_with_username_without_password", Value: of(config.Proxy{Username: "user", Cipher: "aes-256-gcm"}),
			WantError: "proxies[a].cipher is set but password is empty",
		},
		{
			Name: "unsupported_cipher", Value: of(config.Proxy{Password: "secret", Cipher: "rot13"}),
			WantError: `proxies[a].cipher "rot13" is unsupported`,
		},
		{Name: "cipher_and_password", Value: of(config.Proxy{Password: "secret", Cipher: "aes-256-gcm"})},
		{Name: "cipher_case_and_underscore", Value: of(config.Proxy{Password: "secret", Cipher: "AES_256_GCM"})},
		{Name: "cipher_with_both_credentials", Value: of(config.Proxy{Username: "user", Password: "secret", Cipher: "chacha20-ietf-poly1305"})},
		{Name: "explicit_protocols", Value: serving(config.Protocol{Type: "http"}, config.Protocol{Type: "socks5"})},
		{Name: "ss_only", Value: serving(config.Protocol{Type: "ss", Cipher: "aes-256-gcm", Password: "secret"})},
		{Name: "socks4_username_only", Value: serving(config.Protocol{Type: "socks4", Username: "alice"})},
		{Name: "unknown_protocol", Value: serving(config.Protocol{Type: "http"}, config.Protocol{Type: "quic"}), WantError: `proxies[a].protocols[1] "quic" is unknown`},
		{Name: "empty_protocol_type", Value: serving(config.Protocol{Username: "alice"}), WantError: `proxies[a].protocols[0] "" is unknown`},
		{
			Name: "duplicate_protocol", Value: serving(config.Protocol{Type: "http"}, config.Protocol{Type: "socks5"}, config.Protocol{Type: "http"}),
			WantError: `proxies[a].protocols[2] "http" is duplicated`,
		},
		{
			Name: "protocol_username_with_colon", Value: serving(config.Protocol{Type: "http", Username: "a:b", Password: "secret"}),
			WantError: `proxies[a].protocols[0].username "a:b" must not contain ":"`,
		},
		{Name: "protocol_cipher_on_http", Value: serving(config.Protocol{Type: "http", Cipher: "aes-256-gcm"}), WantError: "proxies[a].protocols[0].cipher is only used by ss"},
		{
			Name: "protocol_unsupported_cipher", Value: serving(config.Protocol{Type: "ss", Cipher: "rot13", Password: "secret"}),
			WantError: `proxies[a].protocols[0].cipher "rot13" is unsupported`,
		},
		{Name: "ss_without_cipher", Value: serving(config.Protocol{Type: "ss", Password: "secret"}), WantError: "proxies[a].protocols[0].cipher is empty"},
		{
			Name:      "ss_without_password",
			Value:     of(config.Proxy{Username: "user", Protocols: []config.Protocol{{Type: "http"}, {Type: "ss", Cipher: "aes-256-gcm"}}}),
			WantError: "proxies[a].protocols[1].cipher is set but password is empty",
		},
		{
			Name: "ss_inherits_cipher_without_password", Value: of(config.Proxy{Cipher: "aes-256-gcm", Protocols: []config.Protocol{{Type: "ss"}}}),
			WantError: "proxies[a].cipher is set but password is empty",
		},
		{Name: "ss_inherits_shared_password", Value: of(config.Proxy{Password: "secret", Protocols: []config.Protocol{{Type: "ss", Cipher: "aes-256-gcm"}}})},
		{
			// The shared password is of ss alone, and leaves the others open.
			Name:  "shared_password_for_ss_beside_unauthenticated_http",
			Value: of(config.Proxy{Password: "secret", Protocols: []config.Protocol{{Type: "http"}, {Type: "socks5"}, {Type: "socks4"}, {Type: "ssh"}, {Type: "ss", Cipher: "aes-256-gcm"}}}),
		},
		{Name: "ss_inherits_cipher_and_password", Value: of(config.Proxy{Password: "secret", Cipher: "aes-256-gcm", Protocols: []config.Protocol{{Type: "socks5"}, {Type: "ss"}}})},
		{
			Name: "protocol_password_without_username", Value: serving(config.Protocol{Type: "http", Password: "secret"}),
			WantError: "proxies[a].protocols[0].password is set but username is empty",
		},
		{
			Name:      "protocol_password_without_username_beside_ss",
			Value:     of(config.Proxy{Password: "shared", Protocols: []config.Protocol{{Type: "ss", Cipher: "aes-256-gcm"}, {Type: "socks5", Password: "secret"}}}),
			WantError: "proxies[a].protocols[1].password is set but username is empty",
		},
		{
			Name: "shared_password_without_ss", Value: of(config.Proxy{Password: "secret", Protocols: []config.Protocol{{Type: "http"}}}),
			WantError: "proxies[a].password is set but username is empty",
		},
		{
			Name:      "shared_password_unused_by_ss",
			Value:     of(config.Proxy{Password: "secret", Protocols: []config.Protocol{{Type: "http"}, {Type: "ss", Cipher: "aes-256-gcm", Password: "other"}}}),
			WantError: "proxies[a].password is set but username is empty",
		},
		{Name: "protocol_password_with_inherited_username", Value: of(config.Proxy{Username: "alice", Protocols: []config.Protocol{{Type: "http", Password: "secret"}}})},
		{Name: "protocol_usernames_with_shared_password", Value: of(config.Proxy{Password: "secret", Protocols: []config.Protocol{{Type: "http", Username: "alice"}, {Type: "socks5", Username: "bob"}}})},
		{
			Name: "cipher_without_ss_selected", Value: of(config.Proxy{Password: "secret", Cipher: "aes-256-gcm", Protocols: []config.Protocol{{Type: "http"}}}),
			WantError: "proxies[a].cipher is set but protocols has no ss",
		},
		{Name: "tun_protocol_is_unknown", Value: serving(config.Protocol{Type: "tun"}), WantError: `proxies[a].protocols[0] "tun" is unknown`},
		{Name: "tun_protocol_beside_http_is_unknown", Value: serving(config.Protocol{Type: "http"}, config.Protocol{Type: "tun"}), WantError: `proxies[a].protocols[1] "tun" is unknown`},
		{Name: "listen_way_missing", Value: of(config.Proxy{ListenWay: "w"}), WantError: `proxies[a].listen_way "w" is not one of ways`},
		{Name: "disabled_port", Value: of(config.Proxy{Enabled: new(false), Listen: "127.0.0.1:70000"}), WantError: `proxies[a].listen "127.0.0.1:70000" must have a port from 0 to 65535`},
		{Name: "disabled_listen_way_missing", Value: of(config.Proxy{Enabled: new(false), ListenWay: "w"}), WantError: `proxies[a].listen_way "w" is not one of ways`},
		{Name: "disabled_way_missing", Value: of(config.Proxy{Enabled: new(false), ForwardWay: "w"}), WantError: `proxies[a].forward_way "w" is not one of ways`},
	})
}
