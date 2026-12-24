package dns

import (
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
)

// The URLs among the hosts files are downloaded where the resolver reads them.
func TestTargets(t *testing.T) {
	const url = "https://x.example/hosts"
	r := config.Resolver{HostsFiles: []config.HostsFile{{File: "./hosts"}, {URL: url}, {URL: url, Download: config.Download{Direct: true, Interval: config.Duration(time.Hour)}}}}
	targets := Targets(r, "/conf", config.Download{ForwardWay: "top", Interval: config.Duration(12 * time.Hour)}, 7, nil)
	files, err := LocalHostsFiles(r, "/conf")
	if err != nil || len(targets) != 3 {
		t.Fatalf("targets = %+v, %v", targets, err)
	}
	if got := targets[0]; got.URL != "" || got.File != "" {
		t.Errorf("target of a file = %+v, want none", got)
	}
	if got := targets[1]; got.URL != url || got.File != files[1].Path || got.Way != "top" || got.Interval != 12*time.Hour || got.MaxSize != 7 {
		t.Errorf("target = %+v, want it in %s by the way top", got, files[1].Path)
	}
	if got := targets[2]; got.Way != "" || got.Interval != time.Hour {
		t.Errorf("target = %+v, want it direct every hour", got)
	}
}
