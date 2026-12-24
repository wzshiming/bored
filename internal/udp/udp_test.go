package udp

import (
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/checktest"
)

// TestCheck covers the udp settings.
func TestCheck(t *testing.T) {
	checktest.Run(t, func(c config.UDP) error { return Check(c, "udp") }, []checktest.Case[config.UDP]{
		{Name: "udp_proxy_full_cone", Value: config.UDP{Mode: "proxy", NAT: "full-cone", Idle: config.Duration(2 * time.Minute)}},
		{Name: "udp_block", Value: config.UDP{Mode: "block"}},
		{Name: "udp_direct_symmetric", Value: config.UDP{Mode: "direct", NAT: "symmetric"}},
		{Name: "udp_mode_unknown", Value: config.UDP{Mode: "x"}, WantError: `udp.mode "x" is unknown`},
		{Name: "udp_nat_unknown", Value: config.UDP{NAT: "cone"}, WantError: `udp.nat "cone" is unknown`},
		{
			Name:      "udp_mode_upper_case",
			Value:     config.UDP{Mode: "PROXY"},
			WantError: `udp.mode "PROXY" is unknown`,
		},
		{
			Name:      "udp_mode_leading_space",
			Value:     config.UDP{Mode: " proxy"},
			WantError: `udp.mode " proxy" is unknown`,
		},
		{
			Name:      "udp_mode_auto",
			Value:     config.UDP{Mode: "auto"},
			WantError: `udp.mode "auto" is unknown`,
		},
		{
			Name:      "udp_nat_underscore",
			Value:     config.UDP{NAT: "full_cone"},
			WantError: `udp.nat "full_cone" is unknown`,
		},
	})
}
