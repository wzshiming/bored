package sections

import (
	"testing"

	"github.com/wzshiming/bored/config"
)

func TestValidateEndpoints(t *testing.T) {
	at := func(listen config.Address) config.Endpoint { return config.Endpoint{Listen: listen} }
	set := func(on bool, listen config.Address) config.Endpoint {
		return config.Endpoint{Enabled: &on, Listen: listen}
	}
	taken := []config.Proxy{{Name: "a", Listen: "127.0.0.1:9090"}}
	runValidateCases(t, []validateCase{
		{name: "api_of_loopback", conf: &config.Config{Admin: config.Admin{API: config.API{Endpoint: at("127.0.0.1:9091"), Endpoints: config.AllEndpoints}, Metrics: at("127.0.0.1:9090")}}},
		{name: "api_of_localhost", conf: &config.Config{Admin: config.Admin{API: config.API{Endpoint: at("localhost:9091"), Endpoints: config.AllEndpoints}}}},
		{name: "api_with_a_token", conf: &config.Config{Admin: config.Admin{API: config.API{Endpoint: at("0.0.0.0:9091"), Token: "secret", Endpoints: []string{config.EndpointStatus}}}}},
		{name: "turned_on", conf: &config.Config{Admin: config.Admin{API: config.API{Endpoint: set(true, "127.0.0.1:9091"), Endpoints: config.AllEndpoints}, Metrics: set(true, "127.0.0.1:9090")}}},
		{name: "turned_off_keeps_the_rest", conf: &config.Config{Admin: config.Admin{API: config.API{Endpoint: set(false, "0.0.0.0:9090")}, Metrics: set(false, "127.0.0.1:9090")}, Proxies: taken}},
		{name: "any_port_of_both", conf: &config.Config{Admin: config.Admin{API: config.API{Endpoint: at("127.0.0.1:0"), Endpoints: config.AllEndpoints}, Metrics: at("127.0.0.1:0")}}},
		{name: "one_address_of_both", conf: &config.Config{Admin: config.Admin{API: config.API{Endpoint: at("127.0.0.1:9090"), Endpoints: config.AllEndpoints}, Metrics: at("127.0.0.1:9090")}}},
		{name: "unix_sockets", conf: &config.Config{Admin: config.Admin{API: config.API{Endpoint: at("unix://./api.sock"), Endpoints: config.AllEndpoints}, Metrics: at("unix:///run/metrics.sock")}}},
		{name: "unix_socket_without_a_path", conf: &config.Config{Admin: config.Admin{Metrics: at("unix://")}}, wantError: `admin.metrics.listen "unix://" must name a file after unix://`},
		{name: "unix_socket_of_a_directory", conf: &config.Config{Admin: config.Admin{Metrics: at("unix:///run/")}}, wantError: `admin.metrics.listen "unix:///run/" must name a file after unix://`},
		{name: "unix_socket_of_a_proxy", conf: &config.Config{Proxies: []config.Proxy{{Name: "a", Listen: "unix:///run/a.sock"}}}, wantError: `proxies[a].listen "unix:///run/a.sock" must have a port from 0 to 65535`},
		{name: "metrics_on_without_a_listen", conf: &config.Config{Admin: config.Admin{Metrics: set(true, "")}}, wantError: "admin.metrics.enabled is true, but admin.metrics.listen is not set"},
		{name: "api_on_without_a_listen", conf: &config.Config{Admin: config.Admin{API: config.API{Endpoint: set(true, "")}}}, wantError: "admin.api.enabled is true, but admin.api.listen is not set"},
		{name: "metrics_of_a_host_alone", conf: &config.Config{Admin: config.Admin{Metrics: at("127.0.0.1")}}, wantError: `admin.metrics.listen "127.0.0.1" must be host:port or unix://PATH`},
		{name: "api_off_of_a_bad_port", conf: &config.Config{Admin: config.Admin{API: config.API{Endpoint: set(false, "127.0.0.1:70000")}}}, wantError: `admin.api.listen "127.0.0.1:70000" must have a port from 0 to 65535`},
		{name: "metrics_of_a_port_alone", conf: &config.Config{Admin: config.Admin{Metrics: at("9091")}}, wantError: `admin.metrics.listen "9091" must be host:port or unix://PATH`},
		{name: "metrics_of_a_channel", conf: &config.Config{Admin: config.Admin{Metrics: at("virtual://m")}}, wantError: `admin.metrics.listen "virtual://m" must be host:port or unix://PATH`},
		{
			name:      "metrics_at_a_proxy",
			conf:      &config.Config{Admin: config.Admin{Metrics: at("127.0.0.1:9090")}, Proxies: taken},
			wantError: "admin.metrics.listen 127.0.0.1:9090 is already used by proxies[a]",
		},
		{name: "api_off", conf: &config.Config{Admin: config.Admin{API: config.API{Token: "secret"}}}},
		{
			name:      "api_without_endpoints",
			conf:      &config.Config{Admin: config.Admin{API: config.API{Endpoint: at("127.0.0.1:9091")}}},
			wantError: "admin.api.endpoints names nothing to serve, of status, connections, disconnect, trace, lists, hosts_files, refresh, reset, geoip, servers",
		},
		{
			name:      "api_endpoint_unknown",
			conf:      &config.Config{Admin: config.Admin{API: config.API{Endpoints: []string{config.EndpointStatus, "reboot"}}}},
			wantError: `admin.api.endpoints[1] "reboot" is not an endpoint, which are status, connections, disconnect, trace, lists, hosts_files, refresh, reset, geoip, servers`,
		},
		{
			name:      "api_open_to_others",
			conf:      &config.Config{Admin: config.Admin{API: config.API{Endpoint: at("0.0.0.0:9091"), Endpoints: config.AllEndpoints}}},
			wantError: "admin.api.token is required to listen on 0.0.0.0:9091, which other machines may reach",
		},
	})
}
