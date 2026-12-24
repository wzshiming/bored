package sections

import (
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
)

// TestValidateGeoIP covers the geoip settings.
func TestValidateGeoIP(t *testing.T) {
	runValidateCases(t, []validateCase{
		{
			name: "choices",
			conf: &config.Config{GeoIP: config.GeoIP{Country: "sapics-dbip-city", ASN: "iptoasn-ip2asn-asn", Download: config.Download{Interval: config.Duration(12 * time.Hour)}}},
		},
		{name: "unknown_source", conf: &config.Config{GeoIP: config.GeoIP{Country: "nope"}}, wantError: `geoip: unknown country source "nope"`},
		{
			name:      "short_interval",
			conf:      &config.Config{GeoIP: config.GeoIP{Download: config.Download{Interval: config.Duration(5 * time.Minute)}}},
			wantError: "geoip.download.interval 5m0s is shorter than 1h0m0s",
		},
	})
}
