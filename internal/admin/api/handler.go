// Package api is the REST API of the runtime, by which another program sees what it does and acts on it, and api of
// the section admin of the configuration: where it is served, and what of it. What the runtime runs is told by its configuration file
// alone: nothing here changes that.
//
// Each endpoint is served only when config.API.Endpoints names it, and is not found otherwise:
//
//	status       GET    /apis/status            the proxies, the forwards, the TUN and TPROXY, see entry.Status
//	connections  GET    /apis/connections       the open connections, those of one with ?rule=NAME
//	disconnect   DELETE /apis/connections/{id}  closes one
//	trace        POST   /apis/routes/trace      the path a connection would take
//	lists        GET    /apis/lists             the lists as they are read
//	hosts_files  GET    /apis/hosts-files       the hosts files of the resolvers as they are read
//	refresh      POST   /apis/lists/{name}/refresh, /apis/hosts-files/{name}/refresh
//	                                            reads the files of a list, or the hosts files of a resolver, again, and
//	                                            has those of a URL downloaded again, without waiting for it
//	reset        POST   /apis/stats/reset       counts the traffic and the dials anew, from zero
//	geoip        GET    /apis/geoip             the state of the IP location databases
//	             POST   /apis/geoip/locate      what is known of where addresses are, without waiting for the rest
//	servers      GET    /apis/servers           the names of the servers a hop may name
//
// The bodies are JSON; that of an error is {"error": "why"}.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/entry"
)

// maxBody bounds the body of a request.
const maxBody = 1 << 20

// Runtime is what the API shows of the runtime and acts on it by. What is of type any is answered as its JSON.
type Runtime struct {
	Status func() entry.Status
	// GeoIP is the state of the IP location databases, and Servers the servers a hop may name, without their URLs.
	GeoIP, Servers func() any
	// Locate tells what is known of the addresses of a request, which decode reads the body of the request into.
	Locate func(decode func(request any) error) (any, error)
	// Lists and HostsFiles are the lists and the hosts files of the resolvers as they are read.
	Lists, HostsFiles func() any
	// Connections are the open connections, a list, each with its rule, what carries it: those of the rule called only
	// alone unless it is empty.
	Connections func(only string) any
	// Disconnect closes the connection of id, and fails when there is none.
	Disconnect func(id uint64) error
	// Trace tells the path the connection of a request would take, which decode reads the body of the request into.
	Trace func(ctx context.Context, decode func(request any) error) (any, error)
	// RefreshList and RefreshHostsFiles read the files of the list, or the hosts files of the resolver, of a name again,
	// and have those of a URL downloaded again; they fail when there is none.
	RefreshList, RefreshHostsFiles func(name string) error
	// Reset has the statistics start anew.
	Reset func()
	// NotFound is the error of a Trace whose request names a way there is none of, which is answered as not found.
	NotFound error
}

// New returns the endpoints of the API of runtime that conf names. Unless its token is empty, a request must bear it, as
// Authorization: Bearer TOKEN.
func New(runtime Runtime, conf config.API) http.Handler {
	mux := http.NewServeMux()
	handle := func(endpoint, pattern string, handler http.HandlerFunc) {
		if slices.Contains(conf.Endpoints, endpoint) {
			mux.HandleFunc(pattern, handler)
		}
	}
	handle(config.EndpointStatus, "GET /apis/status", func(w http.ResponseWriter, _ *http.Request) { answer(w, runtime.Status()) })
	handle(config.EndpointLists, "GET /apis/lists", func(w http.ResponseWriter, _ *http.Request) { answer(w, runtime.Lists()) })
	handle(config.EndpointHostsFiles, "GET /apis/hosts-files", func(w http.ResponseWriter, _ *http.Request) { answer(w, runtime.HostsFiles()) })
	handle(config.EndpointGeoIP, "GET /apis/geoip", func(w http.ResponseWriter, _ *http.Request) { answer(w, runtime.GeoIP()) })
	handle(config.EndpointServers, "GET /apis/servers", func(w http.ResponseWriter, _ *http.Request) { answer(w, runtime.Servers()) })
	handle(config.EndpointGeoIP, "POST /apis/geoip/locate", func(w http.ResponseWriter, r *http.Request) {
		located, err := runtime.Locate(decoder(w, r))
		if err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		answer(w, located)
	})
	handle(config.EndpointConnections, "GET /apis/connections", func(w http.ResponseWriter, r *http.Request) {
		answer(w, runtime.Connections(r.URL.Query().Get("rule")))
	})
	handle(config.EndpointDisconnect, "DELETE /apis/connections/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
		if err != nil {
			fail(w, http.StatusBadRequest, errors.New("the id of a connection is a number"))
			return
		}
		if err := runtime.Disconnect(id); err != nil {
			fail(w, http.StatusNotFound, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	handle(config.EndpointTrace, "POST /apis/routes/trace", func(w http.ResponseWriter, r *http.Request) {
		trace, err := runtime.Trace(r.Context(), decoder(w, r))
		if err != nil {
			code := http.StatusBadRequest
			if errors.Is(err, runtime.NotFound) {
				code = http.StatusNotFound
			}
			fail(w, code, err)
			return
		}
		answer(w, trace)
	})
	refresh := func(refresh func(name string) error) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if err := refresh(r.PathValue("name")); err != nil {
				fail(w, http.StatusNotFound, err)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}
	handle(config.EndpointRefresh, "POST /apis/lists/{name}/refresh", refresh(runtime.RefreshList))
	handle(config.EndpointRefresh, "POST /apis/hosts-files/{name}/refresh", refresh(runtime.RefreshHostsFiles))
	handle(config.EndpointReset, "POST /apis/stats/reset", func(w http.ResponseWriter, _ *http.Request) {
		runtime.Reset()
		w.WriteHeader(http.StatusNoContent)
	})
	// A page of another site cannot act on it from a browser of this machine.
	return authorize(http.NewCrossOriginProtection().Handler(mux), conf.Token)
}

// authorize refuses the requests that do not bear token, unless it is empty.
func authorize(handler http.Handler, token string) http.Handler {
	if token == "" {
		return handler
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		borne, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(borne), []byte(token)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			fail(w, http.StatusUnauthorized, errors.New("the token of the API is missing or wrong"))
			return
		}
		handler.ServeHTTP(w, r)
	})
}

// decoder returns what reads the body of r.
func decoder(w http.ResponseWriter, r *http.Request) func(request any) error {
	return func(request any) error {
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
		decoder.DisallowUnknownFields()
		return decoder.Decode(request)
	}
}

func answer(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func fail(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}
