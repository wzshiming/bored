package sections

import (
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/testutil"
)

// TestValidateListen covers where the proxies and the forwards listen, on addresses none else does.
func TestValidateListen(t *testing.T) {
	of := func(all []config.Proxy) *config.Config { return &config.Config{Proxies: all} }
	at := func(listen config.Address) *config.Config { return of([]config.Proxy{{Name: "a", Listen: listen}}) }
	through := func(way config.Way) *config.Config {
		return &config.Config{Proxies: []config.Proxy{{Name: "a", Listen: "127.0.0.1:9000", ListenWay: "w", ForwardWay: "w"}}, Ways: []config.Way{testutil.Named("w", way)}}
	}
	runValidateCases(t, []validateCase{
		{name: "any_port", conf: at("127.0.0.1:0")},
		{name: "unset", conf: at(""), wantError: "proxies[a].listen is not set"},
		{name: "port_out_of_range", conf: at("127.0.0.1:70000"), wantError: `proxies[a].listen "127.0.0.1:70000" must have a port from 0 to 65535`},
		{name: "port_alone", conf: at("1080"), wantError: `proxies[a].listen "1080" must be host:port or virtual://NAME`},
		{name: "host_alone", conf: at("127.0.0.1"), wantError: `proxies[a].listen "127.0.0.1" must be host:port or virtual://NAME`},
		{name: "different_hosts", conf: of([]config.Proxy{{Name: "a", Listen: "127.0.0.1:9000"}, {Name: "b", Listen: "localhost:9000"}})},
		{name: "any_port_twice", conf: of([]config.Proxy{{Name: "a", Listen: "127.0.0.1:0"}, {Name: "b", Listen: "127.0.0.1:0"}})},
		{
			name:      "address_twice",
			conf:      of([]config.Proxy{{Name: "a", Listen: "127.0.0.1:9000"}, {Name: "b", Listen: "127.0.0.1:09000"}}),
			wantError: "proxies[b].listen 127.0.0.1:9000 is already used by proxies[a]",
		},
		{
			name:      "ipv6_address_twice",
			conf:      of([]config.Proxy{{Name: "a", Listen: "[::1]:9000"}, {Name: "b", Listen: "[::1]:9000"}}),
			wantError: "proxies[b].listen [::1]:9000 is already used by proxies[a]",
		},
		{
			name:      "address_of_a_proxy_and_a_forward",
			conf:      &config.Config{Proxies: []config.Proxy{{Name: "z", Listen: "127.0.0.1:9000"}}, Forwards: []config.Forward{{Name: "a", Listen: "127.0.0.1:9000", Forward: "127.0.0.1:80"}}},
			wantError: "forwards[a].listen 127.0.0.1:9000 is already used by proxies[z]",
		},
		{
			name: "address_of_disabled_ones",
			conf: of([]config.Proxy{{Name: "a", Enabled: new(false), Listen: "127.0.0.1:9000"}, {Name: "b", Listen: "127.0.0.1:9000"}, {Name: "c", Enabled: new(false), Listen: "127.0.0.1:9000"}}),
		},
		{
			name: "address_of_servers",
			conf: &config.Config{
				Proxies:  []config.Proxy{{Name: "a", Listen: "127.0.0.1:9000", ListenWay: "far"}, {Name: "b", Listen: "127.0.0.1:9000"}, {Name: "c", Listen: "127.0.0.1:9000", ListenWay: "other"}},
				Forwards: []config.Forward{{Name: "d", Listen: "127.0.0.1:9000", ListenWay: "far", Forward: "127.0.0.1:80"}},
				Ways:     []config.Way{{Name: "far", Hops: []config.Hop{{"ssh://user@host:22"}}}, {Name: "other", Hops: []config.Hop{{"ssh://user@other:22"}}}},
			},
		},
		{name: "in_and_out_by_one_way", conf: through(config.Way{Hops: []config.Hop{{"ssh://user@host:22"}}, Routes: []config.Route{{Action: config.ActionDirect}}})},
		{
			name: "listen_way_without_hops", conf: through(config.Way{Routes: []config.Route{{Hops: []config.Hop{{"ssh://user@host:22"}}}}}),
			wantError: `proxies[a].listen_way "w" names a way without hops, which has no server to listen`,
		},
		{
			name:      "forward_listen_way_without_hops",
			conf:      &config.Config{Forwards: []config.Forward{{Name: "f", Listen: "127.0.0.1:9000", ListenWay: "w", Forward: "127.0.0.1:80"}}, Ways: []config.Way{{Name: "w"}}},
			wantError: `forwards[f].listen_way "w" names a way without hops, which has no server to listen`,
		},
		{
			name: "channel",
			conf: &config.Config{
				Proxies:  []config.Proxy{{Name: "exit", Listen: "virtual://x", Username: "user", Password: "secret"}},
				Forwards: []config.Forward{{Name: "entry", Listen: "127.0.0.1:1080", Forward: "virtual://x"}},
			},
		},
		{
			name: "channel_with_listen_way", conf: of([]config.Proxy{{Name: "a", Listen: "virtual://x", ListenWay: "far"}}),
			wantError: "proxies[a].listen_way is set, but proxies[a].listen is an in-process channel, of this machine",
		},
		{name: "channel_blank", conf: at("virtual:// "), wantError: `proxies[a].listen "virtual:// " must name a channel after virtual://, without whitespace or "/"`},
		{name: "channel_without_name", conf: at("virtual://"), wantError: `proxies[a].listen "virtual://" must name a channel after virtual://, without whitespace or "/"`},
		{
			name:      "channel_twice",
			conf:      of([]config.Proxy{{Name: "a", Listen: "virtual://x"}, {Name: "b", Listen: "virtual://x"}}),
			wantError: "proxies[b].listen virtual://x is already used by proxies[a]",
		},
		{
			name: "channel_of_disabled_ones",
			conf: of([]config.Proxy{{Name: "a", Enabled: new(false), Listen: "virtual://x"}, {Name: "b", Listen: "virtual://x"}, {Name: "c", Enabled: new(false), Listen: "virtual://x"}}),
		},
	})
}
