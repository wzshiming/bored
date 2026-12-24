package config_test

import (
	"testing"

	"github.com/wzshiming/bored/config"
)

func TestEndpointIsEnabled(t *testing.T) {
	for _, test := range []struct {
		endpoint config.Endpoint
		want     bool
	}{
		{config.Endpoint{}, false},
		{config.Endpoint{Enabled: new(true)}, false},
		{config.Endpoint{Listen: "127.0.0.1:9090"}, true},
		{config.Endpoint{Enabled: new(true), Listen: "127.0.0.1:9090"}, true},
		{config.Endpoint{Enabled: new(false), Listen: "127.0.0.1:9090"}, false},
	} {
		if got := test.endpoint.IsEnabled(); got != test.want {
			t.Errorf("%+v.IsEnabled() = %v", test.endpoint, got)
		}
	}
}
