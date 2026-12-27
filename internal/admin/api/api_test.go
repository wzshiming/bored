package api

import (
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/checktest"
)

func TestCheckEndpoints(t *testing.T) {
	checktest.Run(t, CheckEndpoints, []checktest.Case[config.API]{
		{Name: "none"},
		{Name: "all", Value: config.API{Endpoints: config.AllEndpoints}},
		{
			Name:      "unknown",
			Value:     config.API{Endpoints: []string{config.EndpointStatus, "reboot"}},
			WantError: `admin.api.endpoints[1] "reboot" is not an endpoint, which are status, connections, disconnect, trace, lists, hosts_files, refresh, reset, geoip, servers`,
		},
	})
}

func TestCheckAccess(t *testing.T) {
	at := func(listen config.Address) config.Endpoint { return config.Endpoint{Listen: listen} }
	checktest.Run(t, CheckAccess, []checktest.Case[config.API]{
		{Name: "off"},
		{Name: "of_this_machine", Value: config.API{Endpoint: at("127.0.0.1:9091"), Endpoints: config.AllEndpoints}},
		{Name: "of_a_unix_socket", Value: config.API{Endpoint: at("unix:///run/api.sock"), Endpoints: config.AllEndpoints}},
		{Name: "with_a_token", Value: config.API{Endpoint: at("0.0.0.0:9091"), Token: "secret", Endpoints: config.AllEndpoints}},
		{
			Name:      "without_endpoints",
			Value:     config.API{Endpoint: at("127.0.0.1:9091")},
			WantError: "admin.api.endpoints names nothing to serve, of status, connections, disconnect, trace, lists, hosts_files, refresh, reset, geoip, servers",
		},
		{
			Name:      "open_to_others",
			Value:     config.API{Endpoint: at("0.0.0.0:9091"), Endpoints: config.AllEndpoints},
			WantError: "admin.api.token is required to listen on 0.0.0.0:9091, which other machines may reach",
		},
	})
}

// A change of what the API serves, but not of where, tells it apart: another address serves it anew.
func TestKey(t *testing.T) {
	base := func() config.API {
		return config.API{Endpoint: config.Endpoint{Listen: "127.0.0.1:9091"}, Token: "secret", Endpoints: []string{config.EndpointStatus}}
	}
	key := Key(base())
	if again := Key(base()); again != key {
		t.Error("the keys of the same settings differ")
	}
	for name, change := range map[string]func(*config.API){
		"token": func(c *config.API) { c.Token = "other" }, "endpoints": func(c *config.API) { c.Endpoints = config.AllEndpoints },
	} {
		changed := base()
		if change(&changed); Key(changed) == key {
			t.Errorf("a change of %s leaves the key as it is", name)
		}
	}
	moved := base()
	if moved.Listen = "127.0.0.1:9092"; Key(moved) != key {
		t.Error("a change of listen changes the key")
	}
}
