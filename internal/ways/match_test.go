package ways

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/wzshiming/bored/config"
	"gopkg.in/yaml.v3"
)

// TestMatchBooleans checks that not, and and or are read beside the kinds from YAML and JSON, are written back the same,
// and are checked to any depth, and that what is a list is given as one.
func TestMatchBooleans(t *testing.T) {
	kinds := func(kind string, values ...string) config.Match {
		return config.Match{Kinds: map[string][]string{kind: values}}
	}
	const text = `
match:
  network: [tcp]
  not: [{geoip: [cn, private]}]
  and:
  - not: [{port: [22]}, {port: [23]}]
  or:
  - {list: [work]}
  - {domain: ["*.example.com"], port: [443]}
action: direct
`
	want := config.Route{Action: config.ActionDirect, Match: config.Match{
		Kinds: map[string][]string{"network": {"tcp"}},
		Not:   config.Matches{kinds("geoip", "cn", "private")},
		And:   config.Matches{{Not: config.Matches{kinds("port", "22"), kinds("port", "23")}}},
		Or:    config.Matches{kinds("list", "work"), {Kinds: map[string][]string{"domain": {"*.example.com"}, "port": {"443"}}}},
	}}
	var fromYAML config.Route
	if err := yaml.Unmarshal([]byte(text), &fromYAML); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(fromYAML, want) {
		t.Fatalf("read from YAML = %+v, want %+v", fromYAML, want)
	}
	written, err := yaml.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var again config.Route
	if err := yaml.Unmarshal(written, &again); err != nil || !reflect.DeepEqual(again, want) {
		t.Fatalf("written to YAML as\n%s\nand read back = %+v, %v", written, again, err)
	}
	data, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	const wantJSON = `{"match":{"and":[{"not":[{"port":["22"]},{"port":["23"]}]}],"network":["tcp"],"not":[{"geoip":["cn","private"]}],"or":[{"list":["work"]},{"domain":["*.example.com"],"port":["443"]}]},"action":"direct"}`
	if string(data) != wantJSON {
		t.Fatalf("written to JSON = %s, want %s", data, wantJSON)
	}
	var fromJSON config.Route
	if err := json.Unmarshal([]byte(wantJSON), &fromJSON); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(fromJSON, want) {
		t.Fatalf("read from JSON = %+v, want %+v", fromJSON, want)
	}
	for _, bad := range []string{`{"match": {"not": "cn"}}`, `{"match": {"or": [{"port": true}]}}`, `{"match": {"and": {"not": [1]}}}`, `{"match": {"network": "tcp"}}`, `{"match": {"port": [443]}}`, `{"match": {"not": {"list": ["work"]}}}`} {
		if err := json.Unmarshal([]byte(bad), &fromJSON); err == nil {
			t.Errorf("JSON %s was read as a route", bad)
		}
	}

	check := func(r config.Route) error {
		return settings{lists: []string{"work"}, ways: []config.Way{{Name: "auto", Routes: []config.Route{r}}}}.check()
	}
	if err := check(want); err != nil {
		t.Fatalf("check = %v", err)
	}
	for _, tt := range []struct {
		match config.Match
		want  string
	}{
		{config.Match{Or: config.Matches{kinds("port", "80"), {Not: config.Matches{kinds("list", "home")}}}}, `ways[auto].routes[0].match.list "home" is not one of lists`},
		{config.Match{Not: config.Matches{{}}}, "ways[auto].routes[0].match.not[0] has no conditions"},
		{config.Match{And: config.Matches{{Or: config.Matches{kinds("geoip", "china")}}}}, `ways[auto].routes[0].match.and[0].or[0].geoip: "china" is no country code`},
	} {
		if err := check(config.Route{Match: tt.match}); err == nil || !strings.HasPrefix(err.Error(), tt.want) {
			t.Errorf("check(%+v) = %v, want an error starting with %q", tt.match, err, tt.want)
		}
	}
}
