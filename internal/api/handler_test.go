package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/entry"
)

// request is what the runtime of these tests traces.
type request struct {
	Way     string           `json:"way"`
	Routes  []map[string]any `json:"routes"`
	Address string           `json:"address"`
	Network string           `json:"network"`
}

var errNoWay = errors.New("no such way")

type object = map[string]any

// fake is a runtime of the one way a and the connection 3 of the rule web, which keeps the request of the last trace in
// traced unless it is nil.
func fake(traced *request) Runtime {
	return Runtime{
		Status: func() entry.Status {
			return entry.Status{Rules: []entry.RuleStatus{{Name: "web", Kind: entry.KindProxy}}}
		},
		Lists:      func() any { return []object{{"name": "ads"}} },
		HostsFiles: func() any { return []object{{"name": "lan"}} },
		GeoIP:      func() any { return object{"state": "ready"} },
		Servers:    func() any { return []object{{"name": "hk"}} },
		Locate: func(decode func(any) error) (any, error) {
			var r struct {
				Addresses []string `json:"addresses"`
			}
			if err := decode(&r); err != nil {
				return nil, err
			}
			return object{r.Addresses[0]: object{"status": "found"}}, nil
		},
		Connections: func(only string) any {
			if only == "none" {
				return []object{}
			}
			return []object{{"id": 3, "rule": "web", "only": only}}
		},
		Disconnect: func(id uint64) error {
			if id != 3 {
				return errors.New("no such connection")
			}
			return nil
		},
		Trace: func(_ context.Context, decode func(any) error) (any, error) {
			var r request
			if err := decode(&r); err != nil {
				return nil, err
			}
			if traced != nil {
				*traced = r
			}
			switch {
			case r.Address == "":
				return nil, errors.New("no address")
			case r.Way != "" && r.Way != "a":
				return nil, fmt.Errorf("%w: %s", errNoWay, r.Way)
			}
			return object{"path": []int{2, 0}}, nil
		},
		RefreshList:       only("ads"),
		RefreshHostsFiles: only("lan"),
		Reset:             func() {},
		NotFound:          errNoWay,
	}
}

// only fails for every name but known.
func only(known string) func(string) error {
	return func(name string) error {
		if name != known {
			return fmt.Errorf("no such one: %s", name)
		}
		return nil
	}
}

func TestAPI(t *testing.T) {
	handler := New(fake(nil), config.API{Endpoints: config.AllEndpoints})
	for _, test := range []struct {
		method, path, body, site string
		code                     int
		want                     string
	}{
		{"GET", "/apis/status", "", "", 200, `{"rules":[{"name":"web","kind":"proxy","running":false}]}`},
		{"GET", "/apis/lists", "", "", 200, `"name":"ads"`},
		{"GET", "/apis/hosts-files", "", "", 200, `"name":"lan"`},
		{"GET", "/apis/geoip", "", "", 200, `{"state":"ready"}`},
		{"POST", "/apis/geoip/locate", `{"addresses":["8.8.8.8"]}`, "", 200, `{"8.8.8.8":{"status":"found"}}`},
		{"POST", "/apis/geoip/locate", `{"address":"8.8.8.8"}`, "", 400, "unknown field"},
		{"POST", "/apis/geoip/locate", `{"addresses":["8.8.8.8"]}`, "cross-site", 403, ""},
		{"GET", "/apis/servers", "", "", 200, `[{"name":"hk"}]`},
		{"GET", "/apis/connections", "", "", 200, `[{"id":3,"only":"","rule":"web"}]`},
		{"GET", "/apis/connections?rule=web", "", "", 200, `"only":"web"`},
		{"GET", "/apis/connections?rule=none", "", "", 200, "[]"},
		{"DELETE", "/apis/connections/3", "", "", 204, ""},
		{"DELETE", "/apis/connections/7", "", "", 404, `"error"`},
		{"DELETE", "/apis/connections/x", "", "", 400, "is a number"},
		{"DELETE", "/apis/connections/7", "", "cross-site", 403, ""},
		{"POST", "/apis/routes/trace", `{"way":"a","address":"x.example"}`, "", 200, `"path":[2,0]`},
		{"POST", "/apis/routes/trace", `{"routes":[{"action":"direct"}],"address":"x.example"}`, "", 200, `"path":[2,0]`},
		{"POST", "/apis/routes/trace", `{"way":"b","address":"x.example"}`, "", 404, "no such way: b"},
		{"POST", "/apis/routes/trace", `{"way":"a"}`, "", 400, "no address"},
		{"POST", "/apis/routes/trace", `{"rule":"a","address":"x.example"}`, "", 400, "unknown field"},
		{"POST", "/apis/routes/trace", `{`, "", 400, `"error"`},
		{"POST", "/apis/lists/ads/refresh", "", "", 204, ""},
		{"POST", "/apis/lists/lan/refresh", "", "", 404, "no such one: lan"},
		{"POST", "/apis/hosts-files/lan/refresh", "", "", 204, ""},
		{"POST", "/apis/hosts-files/ads/refresh", "", "", 404, "no such one: ads"},
		{"POST", "/apis/lists/ads/refresh", "", "cross-site", 403, ""},
		{"GET", "/apis/lists/ads/refresh", "", "", 405, ""},
		{"POST", "/apis/stats/reset", "", "", 204, ""},
		{"POST", "/apis/stats/reset", "", "cross-site", 403, ""},
		{"GET", "/apis/nothing", "", "", http.StatusNotFound, ""},
	} {
		request := httptest.NewRequest(test.method, test.path, strings.NewReader(test.body))
		if test.site != "" {
			request.Header.Set("Sec-Fetch-Site", test.site)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.code || !strings.Contains(response.Body.String(), test.want) {
			t.Errorf("%s %s %s = %d %s, want %d with %s", test.method, test.path, test.body, response.Code, response.Body, test.code, test.want)
		}
	}
}

// The runtime traces the request as it was sent.
func TestTraceHandsTheRequestOn(t *testing.T) {
	var traced request
	handler := New(fake(&traced), config.API{Endpoints: []string{config.EndpointTrace}})
	body := `{"way":"a","routes":[{"action":"direct"}],"address":"x.example:443","network":"udp"}`
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("POST", "/apis/routes/trace", strings.NewReader(body)))
	want := request{Way: "a", Routes: []map[string]any{{"action": "direct"}}, Address: "x.example:443", Network: "udp"}
	if response.Code != http.StatusOK || !reflect.DeepEqual(traced, want) {
		t.Fatalf("traced %+v with %d %s, want %+v", traced, response.Code, response.Body, want)
	}
}

// A request must bear the token of the API once it has one.
func TestAPIAsksForItsToken(t *testing.T) {
	handler := New(fake(nil), config.API{Token: "secret", Endpoints: config.AllEndpoints})
	for authorization, want := range map[string]int{"": 401, "Bearer wrong": 401, "secret": 401, "Bearer secret": 200} {
		request := httptest.NewRequest("GET", "/apis/status", nil)
		if authorization != "" {
			request.Header.Set("Authorization", authorization)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != want {
			t.Errorf("Authorization %q = %d, want %d", authorization, response.Code, want)
		}
	}
}

// Each endpoint is served by its own name alone.
func TestEndpointsAreServedByName(t *testing.T) {
	requests := map[string][2]string{
		config.EndpointStatus:      {"GET", "/apis/status"},
		config.EndpointConnections: {"GET", "/apis/connections"},
		config.EndpointDisconnect:  {"DELETE", "/apis/connections/x"},
		config.EndpointTrace:       {"POST", "/apis/routes/trace"},
		config.EndpointLists:       {"GET", "/apis/lists"},
		config.EndpointHostsFiles:  {"GET", "/apis/hosts-files"},
		config.EndpointRefresh:     {"POST", "/apis/lists/ads/refresh"},
		config.EndpointReset:       {"POST", "/apis/stats/reset"},
		config.EndpointGeoIP:       {"GET", "/apis/geoip"},
		config.EndpointServers:     {"GET", "/apis/servers"},
	}
	for _, enabled := range config.AllEndpoints {
		handler := New(fake(nil), config.API{Endpoints: []string{enabled}})
		for name, request := range requests {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(request[0], request[1], nil))
			if served := response.Code != http.StatusNotFound; served != (name == enabled) {
				t.Errorf("with %s alone, %s %s = %d", enabled, request[0], request[1], response.Code)
			}
		}
	}
}
