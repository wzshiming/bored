package sections

import (
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/capture"
)

// TestValidateCapture covers what the TUN and TPROXY share, and the ways they go out by.
func TestValidateCapture(t *testing.T) {
	office := []config.Way{{Name: "w"}}
	runValidateCases(t, []validateCase{
		{name: "tun", conf: &config.Config{Ways: office, TUN: config.TUN{Enabled: true, ForwardWay: "w"}}},
		{name: "tproxy", conf: &config.Config{Ways: office, TPROXY: config.TPROXY{Enabled: true, ForwardWay: "w"}}},
		{name: "both", conf: &config.Config{Ways: office, TUN: config.TUN{Enabled: true, ForwardWay: "w"}, TPROXY: config.TPROXY{Enabled: true}}},
		{name: "without_a_way", conf: &config.Config{TUN: config.TUN{Enabled: true}, TPROXY: config.TPROXY{Enabled: true}}},
		{name: "off_keeps_the_rest", conf: &config.Config{Ways: office, TUN: config.TUN{ForwardWay: "w", MTU: 1400}, TPROXY: config.TPROXY{ForwardWay: "w", Backend: "pf"}}},
		{name: "tun_way_missing", conf: &config.Config{TUN: config.TUN{Enabled: true, ForwardWay: "w"}}, wantError: `tun.forward_way "w" is not one of ways`},
		{name: "tproxy_way_missing", conf: &config.Config{TPROXY: config.TPROXY{Enabled: true, ForwardWay: "w"}}, wantError: `tproxy.forward_way "w" is not one of ways`},
		// What is off is checked as well, for the day it is turned on.
		{name: "tun_off_way_missing", conf: &config.Config{TUN: config.TUN{ForwardWay: "w"}}, wantError: `tun.forward_way "w" is not one of ways`},
		{name: "tproxy_off_way_missing", conf: &config.Config{TPROXY: config.TPROXY{ForwardWay: "w"}}, wantError: `tproxy.forward_way "w" is not one of ways`},
		{
			name:      "fake_ip_is_reserved",
			conf:      &config.Config{TUN: config.TUN{Sets: []config.NetworkSet{{Name: capture.FakeIPSet, Networks: []string{"10.0.0.0/8"}}}}},
			wantError: `tun.sets: "fake_ip" is a word of the rules and cannot be defined`,
		},
		{
			// The rules of the user name the sets of the defaults as the defaults do.
			name: "own_rules_name_fake_ip",
			conf: &config.Config{TUN: config.TUN{Enabled: true}, TPROXY: config.TPROXY{Enabled: true, Rules: []string{"->@fake_ip", "pass<-198.18.0.1", "udp->53", "tcp"}}},
		},
	})
}
