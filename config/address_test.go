package config_test

import (
	"encoding/json"
	"testing"

	"github.com/wzshiming/bored/config"
	"gopkg.in/yaml.v3"
)

// TestAddress covers what an address stands for: the host and the port listened on or dialled, or a channel.
func TestAddress(t *testing.T) {
	for _, test := range []struct {
		address, want, virtual, unix string
		loopback, anyPort            bool
	}{
		{address: "127.0.0.1:0", want: "127.0.0.1:0", loopback: true, anyPort: true},
		{address: "127.0.0.1:01088", want: "127.0.0.1:1088", loopback: true},
		{address: "127.9.9.9:1", want: "127.9.9.9:1", loopback: true},
		{address: "0.0.0.0:1087", want: "0.0.0.0:1087"},
		{address: "10.0.0.5:5432", want: "10.0.0.5:5432"},
		{address: "[::1]:1087", want: "[::1]:1087", loopback: true},
		{address: "[::]:1087", want: "[::]:1087"},
		{address: "localhost:65535", want: "localhost:65535", loopback: true},
		{address: "db.example:0", want: "db.example:0", anyPort: true},
		{address: "virtual://x", want: "virtual://x", virtual: "x"},
		{address: "unix:///run/a b.sock", want: "unix:///run/a b.sock", unix: "/run/a b.sock", loopback: true},
		{address: "unix://", want: "unix://"},
		// One that is none is left as it is, and reached by no one.
		{address: "nowhere", want: "nowhere"},
		{address: "1088", want: "1088"},
		{address: ":0", want: ":0"},
		{address: "", want: ""},
	} {
		a := config.Address(test.address)
		if got := a.String(); got != test.want {
			t.Errorf("Address(%q).String() = %q, want %q", a, got, test.want)
		}
		if got := a.Virtual(); got != test.virtual {
			t.Errorf("Address(%q).Virtual() = %q, want %q", a, got, test.virtual)
		}
		if got := a.Unix(); got != test.unix {
			t.Errorf("Address(%q).Unix() = %q, want %q", a, got, test.unix)
		}
		if got := a.Loopback(); got != test.loopback {
			t.Errorf("Address(%q).Loopback() = %v", a, got)
		}
		if got := a.AnyPort(); got != test.anyPort {
			t.Errorf("Address(%q).AnyPort() = %v", a, got)
		}
	}
}

func TestAddressCheck(t *testing.T) {
	for _, address := range []config.Address{"127.0.0.1:0", "0.0.0.0:65535", "[::]:80", "[::1]:80", "db.example:80", "virtual://a.b-c:1"} {
		if err := address.Check(); err != nil {
			t.Errorf("Address(%q).Check() = %v", address, err)
		}
	}
	for address, want := range map[config.Address]string{
		"":                "is not set",
		"localhost":       `"localhost" must be host:port or virtual://NAME`,
		"127.0.0.1":       `"127.0.0.1" must be host:port or virtual://NAME`,
		"::1":             `"::1" must be host:port or virtual://NAME`,
		"::1:80":          `"::1:80" must be host:port or virtual://NAME`,
		"socks5://a:1080": `"socks5://a:1080" must be host:port or virtual://NAME`,
		"8080":            `"8080" must be host:port or virtual://NAME`,
		":8080":           `":8080" must be host:port or virtual://NAME`,
		"127.0.0.1:70000": `"127.0.0.1:70000" must have a port from 0 to 65535`,
		"127.0.0.1:":      `"127.0.0.1:" must have a port from 0 to 65535`,
		"127.0.0.1:http":  `"127.0.0.1:http" must have a port from 0 to 65535`,
		"127.0.0.1:-1":    `"127.0.0.1:-1" must have a port from 0 to 65535`,
		" 80":             `" 80" must not contain whitespace`,
		"a b:80":          `"a b:80" must not contain whitespace`,
		"virtual://":      `"virtual://" must name a channel after virtual://, without whitespace or "/"`,
		"virtual:// ":     `"virtual:// " must name a channel after virtual://, without whitespace or "/"`,
		"virtual://a\tb":  `"virtual://a\tb" must name a channel after virtual://, without whitespace or "/"`,
		"virtual://a/b":   `"virtual://a/b" must name a channel after virtual://, without whitespace or "/"`,
	} {
		if err := address.Check(); err == nil || err.Error() != want {
			t.Errorf("Address(%q).Check() = %v, want %q", address, err, want)
		}
	}
}

// An address is written as it was read.
func TestAddressText(t *testing.T) {
	var forward struct {
		Listen  config.Address `yaml:"listen" json:"listen"`
		Forward config.Address `yaml:"forward" json:"forward"`
	}
	if err := yaml.Unmarshal([]byte("listen: 127.0.0.1:8080\nforward: db.example:5432\n"), &forward); err != nil || forward.Listen != "127.0.0.1:8080" || forward.Forward != "db.example:5432" {
		t.Fatalf("read %+v, %v", forward, err)
	}
	out, err := yaml.Marshal(forward)
	if err != nil {
		t.Fatal(err)
	}
	if want := "listen: 127.0.0.1:8080\nforward: db.example:5432\n"; string(out) != want {
		t.Errorf("yaml = %q, want %q", out, want)
	}
	if out, err := json.Marshal(forward); err != nil || string(out) != `{"listen":"127.0.0.1:8080","forward":"db.example:5432"}` {
		t.Errorf("json = %s, %v", out, err)
	}
}
