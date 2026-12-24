package metrics

import (
	"context"
	"encoding/json"
	"net"
	"slices"
	"testing"

	"github.com/wzshiming/bridge"
)

// Connections are listed with what carries each, or those of one alone.
func TestConnectionsOfOneRule(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "web"}, {Name: "tun"}})
	for _, name := range []string{"web", "tun"} {
		inner, peer := net.Pipe()
		t.Cleanup(func() { peer.Close() })
		connected, err := wrapDialer(registry.Rule(name), bridge.DialFunc(func(context.Context, string, string) (net.Conn, error) {
			return inner, nil
		})).DialContext(t.Context(), "tcp", name+".example:443")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { connected.Close() })
	}
	for only, want := range map[string][]string{"": {"web", "tun"}, "tun": {"tun"}, "web": {"web"}, "none": {}} {
		data, err := json.Marshal(registry.Connections(only))
		if err != nil {
			t.Fatal(err)
		}
		var connections []struct{ Rule, Target string }
		if err := json.Unmarshal(data, &connections); err != nil || connections == nil {
			t.Fatalf("%q: %s, %v", only, data, err)
		}
		got := []string{}
		for _, connection := range connections {
			got = append(got, connection.Rule)
			if connection.Target != connection.Rule+".example:443" {
				t.Errorf("%q: the target of %s is %s", only, connection.Rule, connection.Target)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q: connections of %v, want %v", only, got, want)
		}
	}
}
