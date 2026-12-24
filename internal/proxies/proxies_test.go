package proxies

import (
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/checktest"
	"gopkg.in/yaml.v3"
)

func TestServedProtocols(t *testing.T) {
	defaults := []config.Protocol{{Type: "http"}, {Type: "socks5"}, {Type: "socks4"}, {Type: "ssh"}}
	withShared := func(username, password string, protocols ...config.Protocol) []config.Protocol {
		for index := range protocols {
			protocols[index].Username, protocols[index].Password = username, password
		}
		return protocols
	}
	for _, test := range []struct {
		name  string
		proxy config.Proxy
		want  []config.Protocol
	}{
		{name: "empty", want: defaults},
		{name: "shared_credentials", proxy: config.Proxy{Username: "user", Password: "secret"}, want: withShared("user", "secret", slices.Clone(defaults)...)},
		{
			name:  "shared_cipher",
			proxy: config.Proxy{Password: "secret", Cipher: "aes-256-gcm"},
			want:  append(withShared("", "secret", slices.Clone(defaults)...), config.Protocol{Type: "ss", Password: "secret", Cipher: "aes-256-gcm"}),
		},
		{name: "explicit_only", proxy: config.Proxy{Cipher: "aes-256-gcm", Protocols: []config.Protocol{{Type: "socks5"}}}, want: []config.Protocol{{Type: "socks5"}}},
		{
			name:  "inherit_shared",
			proxy: config.Proxy{Username: "user", Password: "secret", Cipher: "aes-256-gcm", Protocols: []config.Protocol{{Type: "http"}, {Type: "ss"}, {Type: "socks4", Username: "bob"}}},
			want: []config.Protocol{
				{Type: "http", Username: "user", Password: "secret"},
				{Type: "ss", Username: "user", Password: "secret", Cipher: "aes-256-gcm"},
				{Type: "socks4", Username: "bob", Password: "secret"},
			},
		},
		{
			name:  "override_shared",
			proxy: config.Proxy{Username: "user", Password: "secret", Cipher: "aes-256-gcm", Protocols: []config.Protocol{{Type: "ss", Password: "other", Cipher: "chacha20-ietf-poly1305"}, {Type: "http", Username: "alice", Password: "pw"}}},
			want: []config.Protocol{
				{Type: "ss", Username: "user", Password: "other", Cipher: "chacha20-ietf-poly1305"},
				{Type: "http", Username: "alice", Password: "pw"},
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := slices.Clone(test.proxy.Protocols)
			got := ServedProtocols(test.proxy)
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("ServedProtocols() = %#v, want %#v", got, test.want)
			}
			if !reflect.DeepEqual(test.proxy.Protocols, before) {
				t.Fatalf("ServedProtocols() mutated Protocols: %#v", test.proxy.Protocols)
			}
			if len(test.proxy.Protocols) != 0 {
				got[0].Type = "mutated"
				if test.proxy.Protocols[0].Type == "mutated" {
					t.Fatal("ServedProtocols() shares its backing array with Protocols")
				}
			}
		})
	}
	if !slices.Equal(config.DefaultProtocols, []string{"http", "socks5", "socks4", "ssh"}) {
		t.Fatalf("DefaultProtocols = %v", config.DefaultProtocols)
	}
}

func TestProtocolUser(t *testing.T) {
	for _, test := range []struct {
		name     string
		protocol config.Protocol
		want     string
	}{
		{name: "unauthenticated", protocol: config.Protocol{Type: "http"}},
		{name: "password_only", protocol: config.Protocol{Type: "socks5", Password: "secret"}},
		{name: "username_only", protocol: config.Protocol{Type: "ssh", Username: "user"}, want: "user"},
		{name: "username_and_password", protocol: config.Protocol{Type: "http", Username: "user@host", Password: "p:a/ss"}, want: url.UserPassword("user@host", "p:a/ss").String()},
		{name: "socks4_drops_password", protocol: config.Protocol{Type: "socks4", Username: "user", Password: "secret"}, want: "user"},
		{name: "ss", protocol: config.Protocol{Type: "ss", Username: "user", Password: "p:a/ss", Cipher: "aes-256-gcm"}, want: url.UserPassword("aes-256-gcm", "p:a/ss").String()},
		{name: "ss_without_cipher", protocol: config.Protocol{Type: "ss", Password: "secret"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			user := User(test.protocol)
			if test.want == "" {
				if user != nil {
					t.Fatalf("User() = %v, want nil", user)
				}
				return
			}
			if user == nil || user.String() != test.want {
				t.Fatalf("User() = %v, want %q", user, test.want)
			}
		})
	}
}

func TestProxySchema(t *testing.T) {
	checktest.Text(t, config.Proxy{Name: "a", Listen: "127.0.0.1:1080", Password: "secret", Cipher: "aes-256-gcm"},
		"name: a\nlisten: 127.0.0.1:1080\npassword: secret\ncipher: aes-256-gcm\n",
		`{"name":"a","listen":"127.0.0.1:1080","password":"secret","cipher":"aes-256-gcm"}`)
	checktest.Text(t, config.Proxy{Name: "a", Listen: "127.0.0.1:1080", Password: "secret", Protocols: []config.Protocol{{Type: "socks5"}, {Type: "http", Username: "alice"}, {Type: "ss", Cipher: "aes-256-gcm", Password: "other"}}},
		"name: a\nlisten: 127.0.0.1:1080\nprotocols:\n    - type: socks5\n    - type: http\n      username: alice\n    - type: ss\n      password: other\n      cipher: aes-256-gcm\npassword: secret\n",
		`{"name":"a","listen":"127.0.0.1:1080","protocols":[{"type":"socks5"},{"type":"http","username":"alice"},{"type":"ss","password":"other","cipher":"aes-256-gcm"}],"password":"secret"}`)
	checktest.Text(t, config.Proxy{Name: "a", Enabled: new(false), Listen: "0.0.0.0:9000", ListenWay: "l", ForwardWay: "w"},
		"name: a\nenabled: false\nlisten: 0.0.0.0:9000\nlisten_way: l\nforward_way: w\n",
		`{"name":"a","enabled":false,"listen":"0.0.0.0:9000","listen_way":"l","forward_way":"w"}`)
}

// A protocol is a mapping, and refuses what is no key of it as the rest of the config does.
func TestProtocolYAML(t *testing.T) {
	read := func(protocols string) ([]config.Protocol, error) {
		var proxies map[string][]config.Proxy
		decoder := yaml.NewDecoder(strings.NewReader("proxies:\n- name: a\n  listen: '127.0.0.1:1080'\n  protocols: " + protocols + "\n"))
		decoder.KnownFields(true)
		if err := decoder.Decode(&proxies); err != nil {
			return nil, err
		}
		return proxies["proxies"][0].Protocols, nil
	}
	got, err := read("[{type: http}, {<<: {cipher: aes-256-gcm}, type: ss, password: secret}, {type: socks4, username: bob}]")
	if want := []config.Protocol{{Type: "http"}, {Type: "ss", Cipher: "aes-256-gcm", Password: "secret"}, {Type: "socks4", Username: "bob"}}; err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("read %+v, %v, want %+v", got, err, want)
	}
	for text, want := range map[string]string{
		"[{type: http}, {type: ss, method: aes-256-gcm}]": "line 4: field method not found",
		"[[http]]":                               "cannot unmarshal",
		"[{<<: {method: x}, type: ss}]":          "field method not found",
		"[{<<: [&m {method: x}], type: ss}, *m]": "field method not found",
		"[{type: http, type: ss}]":               "already defined",
		"[http]":                                 "cannot unmarshal !!str `http` into config.Protocol",
		"http":                                   "cannot unmarshal",
	} {
		if got, err := read(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("protocols %s read as %+v, %v, want %q", text, got, err, want)
		}
	}
}

func TestProxyIsEnabled(t *testing.T) {
	for _, test := range []struct {
		enabled *bool
		want    bool
	}{{nil, true}, {new(true), true}, {new(false), false}} {
		if got := (config.Proxy{Enabled: test.enabled}).IsEnabled(); got != test.want {
			t.Errorf("Proxy.IsEnabled() = %v, want %v", got, test.want)
		}
	}
}
