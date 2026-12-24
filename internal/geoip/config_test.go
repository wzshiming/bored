package geoip

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
)

func TestConfigSettings(t *testing.T) {
	got, err := SettingsOf(config.GeoIP{Download: config.Download{Interval: config.Duration(48 * time.Hour)}}, "/conf")
	if err != nil {
		t.Fatal(err)
	}
	want := Settings{
		CountrySource: config.Default().GeoIP.Country,
		ASNSource:     config.Default().GeoIP.ASN,
		DownloadPath:  filepath.Join("/conf", "cache", "iplocation-downloads"),
		CachePath:     filepath.Join("/conf", "cache", "iplocation"),
		// Unset means on.
		ResolveNames: true,
	}
	if got != want {
		t.Fatalf("Settings = %+v, want %+v", got, want)
	}
	got, err = SettingsOf(config.GeoIP{ResolveDomains: new(false)}, "/conf")
	if err != nil || got.ResolveNames || got.Disabled {
		t.Fatalf("resolve_domains: false gave %+v, %v", got, err)
	}
	got, err = SettingsOf(config.GeoIP{Enabled: new(false)}, "/conf")
	if err != nil || !got.Disabled || !got.ResolveNames {
		t.Fatalf("enabled: false gave %+v, %v", got, err)
	}
}
