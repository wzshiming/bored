package lists

import (
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
)

// The URLs among the sources are downloaded where the sources are read, by the way and as often as they or download at the
// top tell; what the format of a source cannot read is refused.
func TestTargets(t *testing.T) {
	const dir = "/conf"
	top := config.Download{ForwardWay: "top", Interval: config.Duration(12 * time.Hour)}
	c := config.List{Sources: []config.Source{
		{URL: "https://x.example/shared"},
		{File: "./file"},
		{URL: "https://x.example/own", Format: "geosite", Download: config.Download{ForwardWay: "own", Interval: config.Duration(48 * time.Hour)}},
		{URL: "https://x.example/direct", Download: config.Download{Direct: true}},
	}}
	targets := Targets(c, dir, top)
	want := []value.Target{
		{URL: "https://x.example/shared", Way: "top", Interval: 12 * time.Hour},
		{},
		{URL: "https://x.example/own", Way: "own", Interval: 48 * time.Hour},
		{URL: "https://x.example/direct", Interval: 12 * time.Hour},
	}
	if len(targets) != len(want) {
		t.Fatalf("targets = %+v", targets)
	}
	for i, want := range want {
		got := targets[i]
		if want.URL != "" {
			source, err := sourceOf(c.Sources[i], dir)
			if err != nil {
				t.Fatal(err)
			}
			want.File = source.File
		}
		if got.URL != want.URL || got.File != want.File || got.Way != want.Way || got.Interval != want.Interval {
			t.Errorf("target %d = %+v, want %+v", i, got, want)
		}
	}
	content := []byte("a.example\n")
	if err := targets[0].Check(content); err != nil {
		t.Errorf("a list is refused: %v", err)
	}
	if err := targets[2].Check(content); err == nil {
		t.Error("a text is taken for a geosite.dat")
	}
}
