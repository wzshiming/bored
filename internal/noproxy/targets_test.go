package noproxy

import (
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
)

// The URLs of from_file are downloaded directly whatever way download at the top names, as often as it tells.
func TestTargets(t *testing.T) {
	const url = "https://x.example/no_proxy"
	c := config.NoProxy{FromFile: []string{url, "./no_proxy"}}
	targets := Targets(c, "/conf", config.Download{ForwardWay: "top", Interval: config.Duration(12 * time.Hour)})
	if len(targets) != 1 || targets[0].URL != url || targets[0].File != value.CacheFile(CacheDir("/conf"), url) || targets[0].Way != "" || targets[0].Interval != 12*time.Hour {
		t.Fatalf("targets = %+v, want the URL alone, directly every 12h", targets)
	}
}
