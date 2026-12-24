package ip

import (
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/checktest"
)

// TestValidateIP covers the ip settings.
func TestValidateIP(t *testing.T) {
	checktest.Run(t, func(c config.IP) error { return Check(c, "ip") }, []checktest.Case[config.IP]{
		{Name: "ip_disable_ipv6", Value: config.IP{IPv6: config.Switch{Enabled: new(false)}}},
		{Name: "ip_disable_ipv4", Value: config.IP{IPv4: config.Switch{Enabled: new(false)}}},
		{
			Name:      "ip_disable_both_families",
			Value:     config.IP{IPv4: config.Switch{Enabled: new(false)}, IPv6: config.Switch{Enabled: new(false)}},
			WantError: "ip.ipv4.enabled and ip.ipv6.enabled cannot both be false: no address would be left",
		},
	})
}
