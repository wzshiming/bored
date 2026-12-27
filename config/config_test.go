package config_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/bored"
	"github.com/wzshiming/bored/config"
	"gopkg.in/yaml.v3"
)

// TestConfigSections has each section read and written at the top of the config, alone.
func TestConfigSections(t *testing.T) {
	zero, err := yaml.Marshal(config.Config{})
	if err != nil || string(zero) != "{}\n" {
		t.Errorf("zero config yaml = %q, %v, want nothing in it", zero, err)
	}
	for _, testCase := range []struct {
		name, in string
		want     config.Config
		// out is the yaml of want, whole: its unset keys are left out.
		out string
	}{
		{
			name: "proxies",
			in:   "proxies: [{name: a, listen: '127.0.0.1:1080', forward_way: w}]\n",
			want: config.Config{Proxies: []config.Proxy{{Name: "a", Listen: "127.0.0.1:1080", ForwardWay: "w"}}},
			out:  "proxies:\n    - name: a\n      listen: 127.0.0.1:1080\n      forward_way: w\n",
		},
		{
			name: "forwards",
			in:   "forwards: [{name: db, enabled: false, listen: 0.0.0.0:15432, forward: 10.0.0.5:5432}]\n",
			want: config.Config{Forwards: []config.Forward{{Name: "db", Enabled: new(false), Listen: "0.0.0.0:15432", Forward: "10.0.0.5:5432"}}},
			out:  "forwards:\n    - name: db\n      enabled: false\n      listen: 0.0.0.0:15432\n      forward: 10.0.0.5:5432\n",
		},
		{
			name: "ways_and_servers",
			in:   "ways: [{name: w, hops: [[hk]], dns: d}]\nservers: [{name: hk, urls: ['socks5://hk.example:1080']}]\n",
			want: config.Config{Ways: []config.Way{{Name: "w", Hops: []config.Hop{{"hk"}}, DNS: "d"}}, Servers: []config.Server{{Name: "hk", URLs: config.Hop{"socks5://hk.example:1080"}}}},
			out:  "ways:\n    - name: w\n      hops:\n        - - hk\n      dns: d\nservers:\n    - name: hk\n      urls:\n        - socks5://hk.example:1080\n",
		},
		{
			name: "ssh_config",
			in:   "ssh_config: {enabled: true, file: work}\n",
			want: config.Config{SSHConfig: config.SSHConfig{Enabled: true, File: "work"}},
			out:  "ssh_config:\n    enabled: true\n    file: work\n",
		},
		{
			name: "no_proxy",
			in:   "no_proxy: {list: [localhost], from_env: [NO_PROXY], from_file: [./no_proxy.txt]}\n",
			want: config.Config{NoProxy: config.NoProxy{List: []string{"localhost"}, FromEnv: []string{"NO_PROXY"}, FromFile: []string{"./no_proxy.txt"}}},
			out:  "no_proxy:\n    list:\n        - localhost\n    from_env:\n        - NO_PROXY\n    from_file:\n        - ./no_proxy.txt\n",
		},
		{
			name: "udp",
			in:   "udp: {mode: direct, nat: symmetric, idle: 120s}\n",
			want: config.Config{UDP: config.UDP{Mode: config.UDPModeDirect, NAT: config.UDPNATSymmetric, Idle: config.Duration(2 * time.Minute)}},
			out:  "udp:\n    mode: direct\n    nat: symmetric\n    idle: 2m0s\n",
		},
		{
			name: "fake_ip",
			in:   "dns: {fake_ip: {enabled: true, filter: [a.lan]}}\n",
			want: config.Config{DNS: config.DNS{FakeIP: config.FakeIP{Enabled: true, Filter: []string{"a.lan"}}}},
			out:  "dns:\n    fake_ip:\n        enabled: true\n        filter:\n            - a.lan\n",
		},
		{
			name: "dns",
			in:   "dns:\n  default: remote\n  resolvers:\n    - name: remote\n      servers: [tls://dns.google]\n      forward_way: home\n    - {name: local, servers: [192.168.1.1], direct: true, idle: 3s, hosts: {nas.lan: [192.168.1.2]}, system_hosts: true}\n",
			want: config.Config{DNS: config.DNS{Default: "remote", Resolvers: []config.Resolver{
				{Name: "remote", Servers: []string{"tls://dns.google"}, ForwardWay: "home"},
				{Name: "local", Servers: []string{"192.168.1.1"}, Direct: true, Idle: config.Duration(3 * time.Second), Hosts: map[string][]string{"nas.lan": {"192.168.1.2"}}, SystemHosts: true},
			}}},
			out: "dns:\n    default: remote\n    resolvers:\n        - name: remote\n          servers:\n            - tls://dns.google\n          forward_way: home\n        - name: local\n          servers:\n            - 192.168.1.1\n          direct: true\n          idle: 3s\n          hosts:\n            nas.lan:\n                - 192.168.1.2\n          system_hosts: true\n",
		},
		{
			name: "ip",
			in:   "ip: {ipv4: {enabled: false}}\n",
			want: config.Config{IP: config.IP{IPv4: config.Switch{Enabled: new(false)}}},
			out:  "ip:\n    ipv4:\n        enabled: false\n",
		},
		{
			name: "tun_and_tproxy",
			in:   "tun:\n  enabled: true\n  forward_way: w\n  name: utun9\n  mtu: 1400\n  addresses:\n    - 10.99.0.1/24\n  dns: d\ntproxy:\n  backend: pf\n  rules:\n    - tcp@office\n  sets:\n    - {name: office, networks: [10.0.0.0/8]}\n",
			want: config.Config{
				TUN:    config.TUN{Enabled: true, ForwardWay: "w", Name: "utun9", MTU: 1400, Addresses: []string{"10.99.0.1/24"}, DNS: "d"},
				TPROXY: config.TPROXY{Backend: "pf", Rules: []string{"tcp@office"}, Sets: []config.NetworkSet{{Name: "office", Networks: []string{"10.0.0.0/8"}}}},
			},
			out: "tun:\n    enabled: true\n    forward_way: w\n    name: utun9\n    addresses:\n        - 10.99.0.1/24\n    mtu: 1400\n    dns: d\ntproxy:\n    backend: pf\n    rules:\n        - tcp@office\n    sets:\n        - name: office\n          networks:\n            - 10.0.0.0/8\n",
		},
		{
			name: "geoip",
			in:   "geoip: {enabled: false, country: c, asn: a, resolve_domains: false}\n",
			want: config.Config{GeoIP: config.GeoIP{Enabled: new(false), Country: "c", ASN: "a", ResolveDomains: new(false)}},
			out:  "geoip:\n    enabled: false\n    country: c\n    asn: a\n    resolve_domains: false\n",
		},
		{
			name: "admin",
			in:   "admin: {metrics: {listen: '127.0.0.1:9090'}, api: {enabled: false, listen: 0.0.0.0:9091, token: secret, endpoints: [status]}}\n",
			want: config.Config{Admin: config.Admin{Metrics: config.Endpoint{Listen: "127.0.0.1:9090"}, API: config.API{Endpoint: config.Endpoint{Enabled: new(false), Listen: "0.0.0.0:9091"}, Token: "secret", Endpoints: []string{"status"}}}},
			out:  "admin:\n    api:\n        enabled: false\n        listen: 0.0.0.0:9091\n        token: secret\n        endpoints:\n            - status\n    metrics:\n        listen: 127.0.0.1:9090\n",
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			loaded, err := config.Parse([]byte(testCase.in))
			if err != nil || !reflect.DeepEqual(*loaded, testCase.want) {
				t.Fatalf("loaded %+v, %v; want %+v", loaded, err, testCase.want)
			}
			out, err := yaml.Marshal(testCase.want)
			if err != nil {
				t.Fatal(err)
			}
			if string(out) != testCase.out {
				t.Fatalf("config yaml = %q, want %q", out, testCase.out)
			}
			data, err := json.Marshal(testCase.want)
			if err != nil {
				t.Fatal(err)
			}
			var decoded config.Config
			if err := json.Unmarshal(data, &decoded); err != nil || !reflect.DeepEqual(decoded, testCase.want) {
				t.Fatalf("read back from JSON %s = %+v, %v; want %+v", data, decoded, err, testCase.want)
			}
		})
	}
}

// Parse refuses what it does not know, at any depth, rather than leave it out unseen.
func TestParseIsStrict(t *testing.T) {
	for _, test := range []struct{ name, text, want string }{
		{"unknown_section", "proxys: {}", "line 1: field proxys not found"},
		{"unknown_key_of_a_proxy", "proxies:\n- name: a\n  listen: '127.0.0.1:1080'\n  port: 1", "line 4: field port not found"},
		{"unknown_key_of_a_protocol", "proxies: [{name: a, listen: '127.0.0.1:1080', protocols: [{type: http, user: a}]}]", "line 1: field user not found"},
		{"unknown_key_of_a_way", "ways: [{name: w, lb: [a]}]", "field lb not found"},
		{"unknown_key_of_a_route", "ways: [{name: w, routes: [{rule: a}]}]", "field rule not found"},
		{"dns_of_a_route", "ways: [{name: w, routes: [{dns: a}]}]", "field dns not found"},
		{"unknown_key_of_a_resolver", "dns: {resolvers: [{name: g, group: a}]}", "field group not found"},
		{"unknown_key_of_a_server", "servers: [{name: a, lb: [b]}]", "field lb not found"},
		{"unknown_key_of_a_set", "tun: {sets: [{name: a, ips: [10.0.0.1]}]}", "field ips not found"},
		{"unknown_key_of_a_source", "lists: [{name: a, sources: [{path: a}]}]", "field path not found"},
		{"unknown_key_of_the_api", "admin: {api: {host: 127.0.0.1}}", "field host not found"},
		{"unknown_key_of_a_switch", "ip: {ipv6: {disabled: true}}", "field disabled not found"},
		// What goes by another name here, or in another form.
		{"rules", "rules:\n- name: a\n  listen: {host: 127.0.0.1, port: 1087}\n  forward: {way: [{lb: ['socks5://hop:1080']}]}", "line 1: field rules not found"},
		{"nodes", "nodes: [{name: hk, lb: ['socks5://hk.example:1080']}]", "field nodes not found"},
		{"capture", "capture: {enabled: true, mode: tun, rule: a}", "field capture not found"},
		{"defaults", "defaults: {download: {interval: 24h}}", "field defaults not found"},
		{"ip_location", "ip_location: {enabled: false}", "field ip_location not found"},
		{"dns_groups", "dns: {groups: [{name: d}]}", "field groups not found"},
		{"names_as_keys_of_the_proxies", "proxies: {a: {listen: '127.0.0.1:1080'}}", "cannot unmarshal"},
		{"names_as_keys_of_the_forwards", "forwards: {a: {listen: '127.0.0.1:1080', forward: '127.0.0.1:80'}}", "cannot unmarshal"},
		{"names_as_keys_of_the_ways", "ways: {a: {hops: [b]}}", "cannot unmarshal"},
		{"names_as_keys_of_the_servers", "servers: {a: 'socks5://a:1'}", "cannot unmarshal"},
		{"names_as_keys_of_the_resolvers", "dns: {resolvers: {a: {servers: [1.1.1.1]}}}", "cannot unmarshal"},
		{"names_as_keys_of_the_lists", "lists: {ads: {entries: [a.example]}}", "cannot unmarshal"},
		{"names_as_keys_of_the_sets", "tproxy: {sets: {a: [10.0.0.1]}}", "cannot unmarshal"},
		{"hop_of_a_text", "ways: [{name: w, hops: [hk]}]", "cannot unmarshal !!str `hk` into config.Hop"},
		{"urls_of_a_text", "servers: [{name: a, urls: 'socks5://a:1'}]", "into config.Hop"},
		{"protocol_of_a_text", "proxies: [{name: a, protocols: [http]}]", "cannot unmarshal !!str `http` into config.Protocol"},
		{"hosts_of_a_text", "dns: {resolvers: [{name: d, hosts: {a.lan: 192.168.1.2}}]}", "into []string"},
		{"values_of_a_text", "ways: [{name: w, routes: [{match: {list: ads}}]}]", "cannot unmarshal !!str `ads` into []string"},
		{"values_of_a_number", "ways: [{name: w, routes: [{match: {port: 443}}]}]", "cannot unmarshal !!int `443` into []string"},
		{"not_of_a_mapping", "ways: [{name: w, routes: [{match: {not: {list: [ads]}}}]}]", "cannot unmarshal !!map into config.Matches"},
		{"option_of_a_text", "lists: [{name: a, sources: [{file: a, options: {code: cn}}]}]", "cannot unmarshal !!str `cn` into []string"},
		{"seconds", "udp: {idle: 60}", `"60" is not a duration`},
		{"repeated_key", "ways: [{name: a, name: b}]", "already defined"},
		{"repeated_section", "ways: []\nways: []", "already defined"},
		{"not_a_mapping", "[a]", "cannot unmarshal"},
		{"not_yaml", "ways: [", "yaml: line 1"},
		{"several_documents", "ways: [{name: a}]\n---\nways: [{name: b}]", "the configuration is one YAML document, not several"},
		{"empty_second_document", "ways: [{name: a}]\n---\n", "the configuration is one YAML document, not several"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if conf, err := config.Parse([]byte(test.text)); conf != nil || err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("Parse(%q) = %+v, %v, want %q", test.text, conf, err, test.want)
			}
		})
	}
	for _, empty := range []string{"", "\n", "# nothing yet\n", "---\n", "{}", "proxies:\ntun:\n"} {
		if conf, err := config.Parse([]byte(empty)); err != nil || !reflect.DeepEqual(conf, &config.Config{}) {
			t.Errorf("Parse(%q) = %+v, %v, want an empty configuration", empty, conf, err)
		}
	}
	// What it refuses is only what it does not know; the names are up to Validate.
	conf, err := config.Parse([]byte("proxies: [{name: a, listen: '127.0.0.1:1080', forward_way: gone}]"))
	if err != nil {
		t.Fatal(err)
	}
	if err := bored.Validate(conf); err == nil {
		t.Error("bored.Validate() of a way that is not there succeeded")
	}
}

func TestLoad(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.yaml")
	if _, err := config.Load(file); !os.IsNotExist(err) {
		t.Errorf("Load() of no file = %v", err)
	}
	writeFile(t, file, "proxies: [{name: a, listen: '127.0.0.1:1080'}]\n")
	conf, err := config.Load(file)
	if want := (&config.Config{Proxies: []config.Proxy{{Name: "a", Listen: "127.0.0.1:1080"}}}); err != nil || !reflect.DeepEqual(conf, want) {
		t.Errorf("Load() = %+v, %v, want %+v", conf, err, want)
	}
	writeFile(t, file, "rules: []\n")
	if conf, err := config.Load(file); err == nil {
		t.Errorf("Load() of an unknown key = %+v", conf)
	}
}

// writeFile writes content to file.
func writeFile(t *testing.T, file, content string) {
	t.Helper()
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestJSONTags(t *testing.T) {
	tests := []struct {
		name    string
		value   any
		keys    []string
		omitted []string
	}{
		{
			name:    "config",
			value:   config.Config{},
			omitted: []string{"proxies", "forwards", "tun", "tproxy", "ip", "ways", "servers", "ssh_config", "no_proxy", "udp", "dns", "lists", "geoip", "download", "admin"},
		},
		{
			name: "whole_config",
			value: config.Config{
				Proxies: []config.Proxy{{Name: "a"}}, Forwards: []config.Forward{{Name: "b"}}, TUN: config.TUN{MTU: 1400}, TPROXY: config.TPROXY{Backend: "pf"},
				IP: config.IP{IPv4: config.Switch{Enabled: new(false)}}, Ways: []config.Way{{Name: "w"}}, Servers: []config.Server{{Name: "s", URLs: config.Hop{"socks5://s:1"}}},
				SSHConfig: config.SSHConfig{Enabled: true}, NoProxy: config.NoProxy{List: []string{"a"}}, UDP: config.UDP{Idle: 1}, DNS: config.DNS{Default: "d"}, Lists: []config.List{{Name: "l"}},
				GeoIP: config.GeoIP{ASN: "a"}, Download: config.Download{ForwardWay: "w"}, Admin: config.Admin{Metrics: config.Endpoint{Listen: "127.0.0.1:1"}},
			},
			keys: []string{"proxies", "forwards", "tun", "tproxy", "ip", "ways", "servers", "ssh_config", "no_proxy", "udp", "dns", "lists", "geoip", "download", "admin"},
		},
		{name: "dns", value: config.DNS{Default: "g", Resolvers: []config.Resolver{{Name: "g"}}}, keys: []string{"default", "resolvers"}, omitted: []string{"fake_ip"}},
		{name: "dns_with_fake_ip", value: config.DNS{FakeIP: config.FakeIP{Enabled: true}}, keys: []string{"fake_ip"}, omitted: []string{"default", "resolvers"}},
		{
			name:    "resolver",
			value:   config.Resolver{Servers: []string{"1.1.1.1"}},
			keys:    []string{"name", "servers"},
			omitted: []string{"forward_way", "direct", "idle", "hosts", "hosts_files", "system_hosts"},
		},
		{name: "ip", value: config.IP{IPv4: config.Switch{Enabled: new(false)}, IPv6: config.Switch{Enabled: new(true)}}, keys: []string{"ipv4", "ipv6"}},
		{
			name:  "tun",
			value: config.TUN{Enabled: true, ForwardWay: "w", Name: "a", Addresses: []string{"x"}, MTU: 1, Rules: []string{"x"}, Sets: []config.NetworkSet{{Name: "a", Networks: []string{"x"}}}, StrictRoutes: true, Stack: "system", DNS: "d"},
			keys:  []string{"enabled", "forward_way", "name", "addresses", "mtu", "rules", "sets", "strict_routes", "stack", "dns"},
		},
		{
			name:  "tproxy",
			value: config.TPROXY{Enabled: true, ForwardWay: "w", Backend: "pf", Rules: []string{"x"}, Sets: []config.NetworkSet{{Name: "a", Networks: []string{"x"}}}, DNS: "d"},
			keys:  []string{"enabled", "forward_way", "backend", "rules", "sets", "dns"},
		},
		{
			name:    "proxy",
			value:   config.Proxy{},
			keys:    []string{"name", "listen"},
			omitted: []string{"enabled", "listen_way", "protocols", "username", "password", "cipher", "forward_way"},
		},
		{
			name:  "whole_proxy",
			value: config.Proxy{Enabled: new(false), ListenWay: "l", Protocols: []config.Protocol{{Type: "http"}}, Username: "u", Password: "p", Cipher: "c", ForwardWay: "w"},
			keys:  []string{"name", "enabled", "listen", "listen_way", "protocols", "username", "password", "cipher", "forward_way"},
		},
		{name: "forward", value: config.Forward{}, keys: []string{"name", "listen", "forward"}, omitted: []string{"enabled", "listen_way", "forward_way"}},
		{name: "whole_forward", value: config.Forward{Enabled: new(false), ListenWay: "l", ForwardWay: "w"}, keys: []string{"name", "enabled", "listen", "listen_way", "forward", "forward_way"}},
		{name: "way", value: config.Way{}, keys: []string{"name"}, omitted: []string{"hops", "routes", "dns"}},
		{name: "whole_way", value: config.Way{Hops: []config.Hop{{"a"}}, Routes: []config.Route{{}}, DNS: "d"}, keys: []string{"name", "hops", "routes", "dns"}},
		{name: "server", value: config.Server{}, keys: []string{"name", "urls"}},
		{name: "list", value: config.List{}, keys: []string{"name"}, omitted: []string{"entries", "sources"}},
		{name: "set", value: config.NetworkSet{}, keys: []string{"name", "networks"}},
		{name: "route", value: config.Route{}, omitted: []string{"match", "hops", "routes", "action", "forward_way", "dns"}},
		{name: "empty_udp", value: config.UDP{}, omitted: []string{"mode", "nat", "idle"}},
		{name: "udp", value: config.UDP{Mode: config.UDPModeDirect, NAT: config.UDPNATSymmetric, Idle: config.Duration(2 * time.Minute)}, keys: []string{"mode", "nat", "idle"}},
		{name: "protocol", value: config.Protocol{Type: "http"}, keys: []string{"type"}, omitted: []string{"username", "password", "cipher"}},
		{name: "api", value: config.API{Endpoint: config.Endpoint{Enabled: new(true), Listen: "127.0.0.1:1"}, Token: "t", Endpoints: []string{"status"}}, keys: []string{"enabled", "listen", "token", "endpoints"}, omitted: []string{"Endpoint"}},
		{name: "geoip", value: config.GeoIP{Enabled: new(true), Country: "c", ASN: "a", ResolveDomains: new(true), Download: config.Download{Direct: true}}, keys: []string{"enabled", "country", "asn", "resolve_domains", "download"}},
		{name: "no_proxy", value: config.NoProxy{List: []string{"a"}, FromEnv: []string{"b"}, FromFile: []string{"c"}}, keys: []string{"list", "from_env", "from_file"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data, err := json.Marshal(test.value)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(data, &fields); err != nil {
				t.Fatal(err)
			}
			for _, key := range test.keys {
				if _, ok := fields[key]; !ok {
					t.Errorf("JSON %s is missing key %q", data, key)
				}
			}
			for _, key := range test.omitted {
				if _, ok := fields[key]; ok {
					t.Errorf("JSON %s should omit key %q", data, key)
				}
			}
		})
	}
}
