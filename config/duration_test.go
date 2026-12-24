package config_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"gopkg.in/yaml.v3"
)

// TestDuration has a duration read as Go writes it, from YAML and JSON, and written so, and left out when it is unset;
// what is none is told with its line.
func TestDuration(t *testing.T) {
	type timed struct {
		Idle config.Duration `yaml:"idle,omitempty" json:"idle,omitempty"`
	}
	for text, want := range map[string]time.Duration{"90s": 90 * time.Second, "5m": 5 * time.Minute, "24h": 24 * time.Hour, "1h30m": 90 * time.Minute, "250ms": 250 * time.Millisecond, "0": 0, "0s": 0} {
		var fromYAML, fromJSON timed
		if err := yaml.Unmarshal([]byte("idle: "+text), &fromYAML); err != nil || time.Duration(fromYAML.Idle) != want {
			t.Errorf("YAML %q = %v, %v, want %v", text, fromYAML.Idle, err, want)
		}
		if err := json.Unmarshal([]byte(`{"idle":"`+text+`"}`), &fromJSON); err != nil || fromJSON != fromYAML {
			t.Errorf("JSON %q = %v, %v, want %v", text, fromJSON.Idle, err, want)
		}
		out, err := yaml.Marshal(fromYAML)
		if err != nil {
			t.Fatal(err)
		}
		var back timed
		if err := yaml.Unmarshal(out, &back); err != nil || back != fromYAML {
			t.Errorf("%q written as %q and read back as %v, %v", text, out, back.Idle, err)
		}
		if want == 0 && string(out) != "{}\n" {
			t.Errorf("%q written as %q, want nothing", text, out)
		}
	}
	for text, want := range map[string]string{
		"60":    `"60" is not a duration such as 90s, 5m or 24h`,
		"daily": `line 2: "daily" is not a duration such as 90s, 5m or 24h`,
		"1d":    `"1d" is not a duration such as 90s, 5m or 24h`,
		`""`:    `"" is not a duration such as 90s, 5m or 24h`,
		"-5m":   "line 2: the duration -5m is negative",
	} {
		var read map[string]timed
		if err := yaml.Unmarshal([]byte("udp:\n  idle: "+text), &read); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("idle %s read as %+v, %v, want %q", text, read, err, want)
		}
	}
	if err := json.Unmarshal([]byte(`{"idle":60}`), new(timed)); err == nil {
		t.Error("the JSON number 60 was read as a duration")
	}
}
