package sections

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
	"gopkg.in/yaml.v3"
)

// TestRoutesReadFromYAMLAndJSON checks that the routes of a way, with their hops and the routes after them, and the
// lists are read from both, a number in YAML as its text, and written back as they were read.
func TestRoutesReadFromYAMLAndJSON(t *testing.T) {
	const text = `
ways:
- name: auto
  hops: [["socks5://gate.example:1080"]]
  routes:
  - match: {list: [ads]}
    action: reject
  - match:
      geoip: [cn, private]
      port: [80, 8000-8999]
    action: direct
  - match: {domain: ["*.corp.example"]}
  - match: {domain: ["*.jp"], network: [tcp], port: [443]}
    hops:
    - [socks5://tokyo.example:1080]
    - [socks5://a.example:1080, socks5://b.example:1080]
    routes:
    - match: {protocol: [quic]}
      action: reject
    - hops: [[socks5://osaka.example:1080]]
  - {match: {domain: ["*.lan"]}, forward_way: home}
  - hops: [[socks5://us.example:1080]]
- name: home
lists:
- name: ads
  sources:
  - url: https://example.com/ads.txt
    download:
      interval: 12h
  - file: ./ads.txt
    format: abp
- name: corp
  entries: [corp.example, 10.0.0.0/8]
  sources: [{file: ./corp.txt}]
- name: cn
  sources:
  - url: https://example.com/geo.dat
    format: test_tagged
    options: {tag: [cn], attr: [ads, 1]}
`
	want := []config.Route{
		{Match: config.Match{Kinds: map[string][]string{"list": {"ads"}}}, Action: config.ActionReject},
		{Match: config.Match{Kinds: map[string][]string{"geoip": {"cn", "private"}, "port": {"80", "8000-8999"}}}, Action: config.ActionDirect},
		{Match: config.Match{Kinds: map[string][]string{"domain": {"*.corp.example"}}}},
		{
			Match: config.Match{Kinds: map[string][]string{"domain": {"*.jp"}, "network": {"tcp"}, "port": {"443"}}},
			Hops:  []config.Hop{{"socks5://tokyo.example:1080"}, {"socks5://a.example:1080", "socks5://b.example:1080"}},
			Routes: []config.Route{
				{Match: config.Match{Kinds: map[string][]string{"protocol": {"quic"}}}, Action: config.ActionReject},
				{Hops: []config.Hop{{"socks5://osaka.example:1080"}}},
			},
		},
		{Match: config.Match{Kinds: map[string][]string{"domain": {"*.lan"}}}, ForwardWay: "home"},
		{Hops: []config.Hop{{"socks5://us.example:1080"}}},
	}
	conf, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if got := value.Get(conf.Ways, "auto").Routes; !reflect.DeepEqual(got, want) {
		t.Fatalf("routes read from YAML = %+v, want %+v", got, want)
	}
	if err := Validate(conf); err != nil {
		t.Fatal(err)
	}
	wantLists := []config.List{
		{Name: "ads", Sources: []config.Source{{URL: "https://example.com/ads.txt", Download: config.Download{Interval: config.Duration(12 * time.Hour)}}, {File: "./ads.txt", Format: "abp"}}},
		{Name: "corp", Entries: []string{"corp.example", "10.0.0.0/8"}, Sources: []config.Source{{File: "./corp.txt"}}},
		{Name: "cn", Sources: []config.Source{{URL: "https://example.com/geo.dat", Format: "test_tagged", Options: map[string][]string{"tag": {"cn"}, "attr": {"ads", "1"}}}}},
	}
	if !reflect.DeepEqual(conf.Lists, wantLists) {
		t.Fatalf("lists read from YAML = %+v, want %+v", conf.Lists, wantLists)
	}

	// Both write them as they read them.
	for name, codec := range map[string]struct {
		marshal   func(any) ([]byte, error)
		unmarshal func([]byte, any) error
	}{"json": {json.Marshal, json.Unmarshal}, "yaml": {yaml.Marshal, yaml.Unmarshal}} {
		data, err := codec.marshal(conf)
		if err != nil {
			t.Fatal(err)
		}
		var again config.Config
		if err := codec.unmarshal(data, &again); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, data)
		}
		if !reflect.DeepEqual(value.Get(again.Ways, "auto").Routes, want) || !reflect.DeepEqual(again.Lists, wantLists) {
			t.Fatalf("%s: read back %+v and %+v\n%s", name, value.Get(again.Ways, "auto").Routes, again.Lists, data)
		}
	}
	// JSON has every hop as a list, those of the routes too: a URL with a "|" stays one.
	piped := config.Route{Hops: []config.Hop{{"cmd:ssh jump | cat"}}, Routes: []config.Route{{Hops: []config.Hop{{"socks5://a.example:1080"}}}}}
	data, err := json.Marshal(piped)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"hops":[["cmd:ssh jump | cat"]],"routes":[{"hops":[["socks5://a.example:1080"]]}]}`; string(data) != want {
		t.Fatalf("a route written to JSON = %s, want %s", data, want)
	}
	var read config.Route
	for _, bad := range []string{`{"match": {"port": [[443]]}}`, `{"match": {"domain": {"a": "b"}}}`, `{"match": {"port": true}}`, `{"match": {"port": ["443"], "domain": "example.com"}}`, `{"match": {"port": [443]}}`, `{"hops": ["socks5://a:1"]}`} {
		if err := json.Unmarshal([]byte(bad), &read); err == nil {
			t.Errorf("JSON %s was read as a route", bad)
		}
	}
	for _, bad := range []string{"match: {port: [[443]]}", "match: {domain: {a: b}}"} {
		if err := yaml.Unmarshal([]byte(bad), &read); err == nil {
			t.Errorf("YAML %q was read as a route", bad)
		}
	}
}
