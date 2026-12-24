package config_test

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/wzshiming/bored"
	"github.com/wzshiming/bored/config"
	"gopkg.in/yaml.v3"
)

// A program takes the default configuration, adds to it, checks it, and writes the file that bored reads.
func Example() {
	conf := config.Default()
	conf.Proxies = []config.Proxy{{Name: "office", Listen: "127.0.0.1:8080", ForwardWay: "office"}}
	conf.Ways = []config.Way{{
		Name: "office",
		Hops: []config.Hop{{"socks5://hk.example.com:1080"}},
		Routes: []config.Route{{
			Match:  config.Match{Kinds: map[string][]string{"geoip": {"cn", "private"}}},
			Action: config.ActionDirect,
		}},
	}}
	conf.TPROXY.Enabled, conf.TPROXY.ForwardWay = true, "office"
	// Beside Tailscale: what its tunnels send is let through before the default rules capture it.
	conf.TPROXY.Rules = slices.Insert(conf.TPROXY.Rules, 0, "pass:udp<-41641")

	if err := bored.Validate(conf); err != nil {
		fmt.Println(err)
		return
	}
	if _, err := yaml.Marshal(conf); err != nil { // the file
		fmt.Println(err)
		return
	}
	fmt.Println(strings.Join(conf.TPROXY.Rules, "\n"))
	// Output:
	// pass:udp<-41641
	// pass<-@tun_addresses
	// ->@fake_ip
	// udp->53
	// tcp->53
	// pass->@reserved,@local,@no_proxy
	// reject->@ip_off
	// tcp
	// udp
}

// TestDefault has the default configuration valid, written and read the same, and of each caller alone.
func TestDefault(t *testing.T) {
	conf := config.Default()
	for name, change := range map[string]func(*config.Config){
		"off": func(*config.Config) {},
		"on": func(conf *config.Config) {
			conf.TUN.Enabled, conf.TPROXY.Enabled, conf.DNS.FakeIP.Enabled = true, true, true
		},
		"without IPv6": func(conf *config.Config) { conf.TPROXY.Enabled, conf.IP.IPv6.Enabled = true, new(false) },
	} {
		conf := config.Default()
		change(conf)
		if err := bored.Validate(conf); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	data, err := yaml.Marshal(conf)
	if err != nil {
		t.Fatal(err)
	}
	if read, err := config.Parse(data); err != nil || !reflect.DeepEqual(read, conf) {
		t.Errorf("read %+v, %v, want %+v", read, err, conf)
	}
	conf.TUN.Rules[0], conf.DNS.FakeIP.Ranges[0] = "tcp", ""
	if other := config.Default(); other.TUN.Rules[0] == "tcp" || other.DNS.FakeIP.Ranges[0] == "" {
		t.Error("a change of one Default is in another")
	}
}

// TestWrittenAndRead has the file of every key taken by bored, and what was read of it written, as YAML and as JSON, and
// read the same.
func TestWrittenAndRead(t *testing.T) {
	conf, err := config.Load("testdata/full.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := bored.Validate(conf); err != nil {
		t.Fatal(err)
	}
	// The empty list of the file is not written.
	conf.TPROXY.Sets = nil
	for name, marshal := range map[string]func(any) ([]byte, error){"YAML": yaml.Marshal, "JSON": json.Marshal} {
		data, err := marshal(conf)
		if err != nil {
			t.Fatal(err)
		}
		read, err := config.Parse(data)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, data)
		}
		if !reflect.DeepEqual(read, conf) {
			t.Errorf("%s: read %+v, want %+v\n%s", name, read, conf, data)
		}
	}
	if data, err := yaml.Marshal(config.Config{}); err != nil || string(data) != "{}\n" {
		t.Errorf("the zero Config is written as %q, %v", data, err)
	}
}

// TestValidateWhatNoFileHas has Validate refuse what a program can set and no file can have.
func TestValidateWhatNoFileHas(t *testing.T) {
	for want, conf := range map[string]*config.Config{
		`ways[a].routes[0].routes[1].dns "d" is set`: {Ways: []config.Way{{Name: "a", Routes: []config.Route{{Routes: []config.Route{{}, {DNS: "d"}}}}}}},
		"udp.idle -1ns is negative":                  {UDP: config.UDP{Idle: -1}},
		"dns.resolvers[d].idle -1ns is negative":     {DNS: config.DNS{Resolvers: []config.Resolver{{Name: "d", Idle: -1}}}},
		"config is nil":                              nil,
	} {
		if err := bored.Validate(conf); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("Validate() = %v, want %q", err, want)
		}
	}
}

// TestFullFileHasEveryKey checks that testdata/full.yaml, which documents the file, leaves out no key.
func TestFullFileHasEveryKey(t *testing.T) {
	data, err := os.ReadFile("testdata/full.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var file map[string]any
	if err := yaml.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	// keys tells of each key, by the type that has it, whether the file has it.
	keys := map[string]bool{}
	var walk func(typ reflect.Type, value any)
	walk = func(typ reflect.Type, value any) {
		switch typ.Kind() {
		case reflect.Slice:
			items, _ := value.([]any)
			for _, item := range items {
				walk(typ.Elem(), item)
			}
		case reflect.Struct:
			fields, _ := value.(map[string]any)
			for field := range typ.Fields() {
				key, options, _ := strings.Cut(field.Tag.Get("yaml"), ",")
				switch {
				case key == "-":
				case options == "inline":
					walk(field.Type, value)
				default:
					name := typ.Name() + "." + key
					item, ok := fields[key]
					keys[name] = keys[name] || ok
					if ok {
						walk(field.Type, item)
					}
				}
			}
		}
	}
	walk(reflect.TypeFor[config.Config](), file)
	for key, has := range keys {
		if !has {
			t.Errorf("testdata/full.yaml has no %s", key)
		}
	}
	if len(keys) < 80 {
		t.Errorf("looked for %d keys, want all of the configuration", len(keys))
	}
}

// TestTypesArePublic checks that a program can name the type of every field, and set it: all are of this package or of the
// language, and exported.
func TestTypesArePublic(t *testing.T) {
	const of = "github.com/wzshiming/bored/config"
	seen := map[reflect.Type]bool{}
	var walk func(path string, typ reflect.Type)
	walk = func(path string, typ reflect.Type) {
		if seen[typ] {
			return
		}
		seen[typ] = true
		if typ.PkgPath() != "" && typ.PkgPath() != of {
			t.Errorf("%s is a %s, of %s", path, typ, typ.PkgPath())
		}
		switch typ.Kind() {
		case reflect.Pointer, reflect.Slice:
			walk(path, typ.Elem())
		case reflect.Map:
			walk(path, typ.Key())
			walk(path, typ.Elem())
		case reflect.Struct:
			for field := range typ.Fields() {
				if !field.IsExported() {
					t.Errorf("%s.%s is not exported", path, field.Name)
				}
				walk(path+"."+field.Name, field.Type)
			}
		}
	}
	walk("Config", reflect.TypeFor[config.Config]())
	if len(seen) < 20 {
		t.Fatalf("walked %d types, want all of the configuration", len(seen))
	}
}
