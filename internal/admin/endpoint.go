// Package admin is the section admin of the configuration: it serves the metrics and the REST API, each at its own address
// or both at one.
package admin

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/handover"
	"github.com/wzshiming/bored/internal/lib/log"
	"github.com/wzshiming/bored/internal/lib/value"
)

// ErrAPI and ErrMetrics are what errors.Is tells an Error of that name by.
var (
	ErrAPI     = errors.New("the API is not served")
	ErrMetrics = errors.New("the metrics are not served")
)

// Error is why what is called Name is not served where the configuration tells to.
type Error struct {
	Name string
	Err  error
}

func (e *Error) Error() string { return e.Name + ": " + e.Err.Error() }

// Unwrap returns why.
func (e *Error) Unwrap() error { return e.Err }

// Is tells whether target is ErrAPI or ErrMetrics, whichever is that of e.
func (e *Error) Is(target error) bool {
	return target == ErrAPI && strings.Contains(e.Name, apiName) || target == ErrMetrics && strings.Contains(e.Name, metricsName)
}

// Server serves HTTP at one address after another; the zero value serves nothing.
type Server struct {
	// Dir is what the paths of unix sockets with a leading dot are below.
	Dir string

	mu sync.Mutex
	// at is the address it serves at, "" for none, and key what it serves there by.
	at, key  string
	server   *http.Server
	listener net.Listener
	// handler is what answers the requests, of the moment.
	handler atomic.Pointer[http.Handler]
	stopped bool
}

// address is where at is served, "" once it is off.
func address(at config.Endpoint) string {
	if !at.IsEnabled() {
		return ""
	}
	return at.Listen.String()
}

// listen listens at address, a host:port or a unix socket.
func (s *Server) listen(address config.Address) (net.Listener, error) {
	path := address.Unix()
	if path == "" {
		listener, err := net.Listen("tcp", address.String())
		if err != nil {
			return nil, err
		}
		return handover.Listener(listener), nil
	}
	path, err := value.LocalPath(s.Dir, path)
	if err != nil {
		return nil, err
	}
	return listenUnix(path)
}

// Release stops serving unless s serves at at, for a rule or another endpoint that takes the address over.
func (s *Server) Release(at config.Endpoint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.at != address(at) {
		s.close()
	}
}

// Serve serves handler, called name in the log and the errors, where at tells, unless it does already. key differs for
// another handler, which takes the place of the one before while the address, and the requests under way, go on.
func (s *Server) Serve(name string, at config.Endpoint, key string, handler func() http.Handler) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return nil
	}
	if s.server != nil && s.at == address(at) {
		if s.key != key {
			next := handler()
			s.handler.Store(&next)
			s.key = key
		}
		return nil
	}
	s.close()
	if !at.IsEnabled() {
		return nil
	}
	listener, err := s.listen(at.Listen)
	if err != nil {
		return &Error{Name: name, Err: err}
	}
	first := handler()
	s.handler.Store(&first)
	current := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*s.handler.Load()).ServeHTTP(w, r) })
	server := &http.Server{Handler: guardLoopback(listener.Addr(), current), ReadHeaderTimeout: 10 * time.Second}
	s.at, s.key, s.server, s.listener = address(at), key, server, listener
	// The port may be one the system chose.
	log.Info("Serve the "+name, "address", listener.Addr().String())
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error(err, "Serve the "+name, "address", at.Listen.String())
		}
	}()
	return nil
}

// Stop stops serving for good.
func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true
	s.close()
}

// close stops serving. Call it with mu held.
func (s *Server) close() {
	if s.server != nil {
		s.server.Close()
		// The server knows it only once its goroutine came to serve it, and the address is to be free by now.
		s.listener.Close()
	}
	s.at, s.key, s.server, s.listener = "", "", nil, nil
}

// guardLoopback refuses, when address is of this machine alone, the requests for the name of another: a web site whose
// name is made to resolve to loopback (DNS rebinding) would otherwise read where this machine connects to.
func guardLoopback(address net.Addr, handler http.Handler) http.Handler {
	if tcp, ok := address.(*net.TCPAddr); !ok || !tcp.IP.IsLoopback() {
		return handler
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = strings.Trim(r.Host, "[]")
		}
		if _, err := netip.ParseAddr(host); err != nil && host != "" && !strings.EqualFold(host, "localhost") {
			http.Error(w, "host "+r.Host+" is not allowed", http.StatusForbidden)
			return
		}
		handler.ServeHTTP(w, r)
	})
}
