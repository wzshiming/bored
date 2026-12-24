package geoip

import (
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
)

// The databases go by the way of the section, or else that at the top, and follow their schedules unless the section
// tells an interval, whatever that at the top.
func TestTargets(t *testing.T) {
	settings, err := SettingsOf(config.GeoIP{Country: "iptoasn-ip2asn-country", ASN: "iptoasn-ip2asn-asn"}, "/conf")
	if err != nil {
		t.Fatal(err)
	}
	top := config.Download{ForwardWay: "top", Interval: config.Duration(48 * time.Hour)}
	for name, test := range map[string]struct {
		own  config.Download
		way  string
		each time.Duration
	}{
		"of the top":   {config.Download{}, "top", 12 * time.Hour},
		"of their own": {config.Download{ForwardWay: "own", Interval: config.Duration(72 * time.Hour)}, "own", 72 * time.Hour},
		"directly":     {config.Download{Direct: true}, "", 12 * time.Hour},
	} {
		targets := settings.Targets(test.own, top)
		if len(targets) != 2 {
			t.Fatalf("%s: targets = %+v, want one for each IP family", name, targets)
		}
		for _, target := range targets {
			if target.File != settings.File(target.URL) || target.Way != test.way || target.Interval != test.each || !target.Resumes {
				t.Errorf("%s: target = %+v, want it by the way %q every %v", name, target, test.way, test.each)
			}
		}
	}
	settings.Disabled = true
	if targets := settings.Targets(config.Download{}, top); len(targets) != 0 {
		t.Errorf("targets without IP location = %+v", targets)
	}
}
