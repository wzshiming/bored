package forwards

import (
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/checktest"
)

// TestCheck covers the forwards: their targets and ways.
func TestCheck(t *testing.T) {
	check := func(f config.Forward) error {
		return Check(f, "forwards[db]", func(name string) bool { return name == "w" })
	}
	to := func(address config.Address) config.Forward {
		return config.Forward{Listen: "127.0.0.1:15432", Forward: address}
	}
	checktest.Run(t, check, []checktest.Case[config.Forward]{
		{Name: "maximum_ports", Value: config.Forward{Listen: "[::1]:65535", Forward: "127.0.0.1:65535"}},
		{Name: "way", Value: config.Forward{Listen: "127.0.0.1:15432", Forward: "10.0.0.5:5432", ForwardWay: "w"}},
		{Name: "way_missing", Value: config.Forward{Listen: "127.0.0.1:15432", Forward: "10.0.0.5:5432", ForwardWay: "x"}, WantError: `forwards[db].forward_way "x" is not one of ways`},
		{Name: "without_a_target", Value: to(""), WantError: "forwards[db].forward is not set"},
		{Name: "target_without_port", Value: to("10.0.0.5"), WantError: `forwards[db].forward "10.0.0.5" must be host:port or virtual://NAME`},
		{Name: "target_of_port_zero", Value: to("10.0.0.5:0"), WantError: `forwards[db].forward "10.0.0.5:0" must have a port other than 0`},
		{Name: "target_port_out_of_range", Value: to("127.0.0.1:65536"), WantError: `forwards[db].forward "127.0.0.1:65536" must have a port from 0 to 65535`},
		{Name: "without_a_listen", Value: config.Forward{Forward: "127.0.0.1:5432"}, WantError: "forwards[db].listen is not set"},
		{Name: "listen_way", Value: config.Forward{Listen: "127.0.0.1:1", Forward: "127.0.0.1:2", ListenWay: "w", ForwardWay: "w"}},
		{Name: "listen_way_missing", Value: config.Forward{Listen: "127.0.0.1:1", Forward: "127.0.0.1:2", ListenWay: "x"}, WantError: `forwards[db].listen_way "x" is not one of ways`},
		{Name: "virtual_target_nobody_listens_on", Value: to("virtual://nowhere")},
		{
			Name: "virtual_target_with_way", Value: config.Forward{Listen: "127.0.0.1:15432", Forward: "virtual://x", ForwardWay: "w"},
			WantError: "forwards[db].forward_way is set, but forwards[db].forward is an in-process channel, which is dialled by none",
		},
		{Name: "virtual_target_of_a_slash", Value: to("virtual://a/b"), WantError: `forwards[db].forward "virtual://a/b" must name a channel after virtual://, without whitespace or "/"`},
		{
			Name: "virtual_self_loop", Value: config.Forward{Listen: "virtual://x", Forward: "virtual://x"},
			WantError: `forwards[db].forward "virtual://x" loops back to its own listener`,
		},
		{Name: "disabled_target", Value: config.Forward{Enabled: new(false), Listen: "127.0.0.1:15432"}, WantError: "forwards[db].forward is not set"},
	})
}

func TestForwardText(t *testing.T) {
	checktest.Text(t, config.Forward{Name: "a", Listen: "virtual://in", Forward: "virtual://out"}, "name: a\nlisten: virtual://in\nforward: virtual://out\n", `{"name":"a","listen":"virtual://in","forward":"virtual://out"}`)
}

func TestForwardIsEnabled(t *testing.T) {
	for _, test := range []struct {
		enabled *bool
		want    bool
	}{{nil, true}, {new(true), true}, {new(false), false}} {
		if got := (config.Forward{Enabled: test.enabled}).IsEnabled(); got != test.want {
			t.Errorf("Forward.IsEnabled() = %v, want %v", got, test.want)
		}
	}
}
