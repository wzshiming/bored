// Package client asks the REST API of a runtime that runs in another process, where admin.api.listen of its configuration has it
// served: at a port or, as a program beside it on the same machine does best, at a unix socket.
//
//	c, err := client.New("unix:///run/bored.sock", "")
//	if err != nil {
//		return err
//	}
//	defer c.Close()
//	status, err := c.Status(ctx)
//
// Each call takes an endpoint of config.Admin.API.Endpoints, and fails with an *Error where the configuration does not name it.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/wzshiming/bored/config"
)

// maxError bounds what is read of the answer that tells an error, and maxMetrics of the metrics.
const (
	maxError   = 64 << 10
	maxMetrics = 64 << 20
)

// Client asks the API at one address. It may be used by several goroutines at once.
type Client struct {
	base, token string
	http        *http.Client
}

// New returns a client of the API at address, written as config.Endpoint.Listen: host:port, or unix://PATH. The path is as
// this process takes it: a leading tilde or dot has no meaning of its own. token is config.Admin.API.Token, empty for none. It
// connects to nothing yet.
func New(address config.Address, token string) (*Client, error) {
	// No proxy of the environment is told the token.
	transport := &http.Transport{}
	host := address.String()
	if path, ok := strings.CutPrefix(string(address), config.UnixScheme); ok {
		if path == "" {
			return nil, fmt.Errorf("address %q must name a file after %s", address, config.UnixScheme)
		}
		host = "localhost"
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "unix", path)
		}
	} else if address.Virtual() != "" || address.Check() != nil {
		return nil, fmt.Errorf("address %q must be host:port or %sPATH", address, config.UnixScheme)
	}
	return &Client{base: "http://" + host, token: token, http: &http.Client{Transport: transport}}, nil
}

// Close closes the connections that are kept for the next call.
func (c *Client) Close() { c.http.CloseIdleConnections() }

// Error is an answer of the API that is an error.
type Error struct {
	// Code is the status of HTTP: http.StatusUnauthorized for a wrong token, and http.StatusNotFound for what there is none
	// of, an endpoint that is off among it.
	Code int
	// Message is why, as the API tells it.
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("the API answered %d: %s", e.Code, e.Message) }

// Status tells the state of the proxies, the forwards and the captures.
func (c *Client) Status(ctx context.Context) (Status, error) {
	return ask[Status](ctx, c, http.MethodGet, "/apis/status", nil)
}

// Connections are the open connections, those of the proxy, the forward or the capture called rule alone unless it is
// empty.
func (c *Client) Connections(ctx context.Context, rule string) ([]Connection, error) {
	path := "/apis/connections"
	if rule != "" {
		path += "?" + url.Values{"rule": {rule}}.Encode()
	}
	return ask[[]Connection](ctx, c, http.MethodGet, path, nil)
}

// Disconnect closes the connection of the ID id.
func (c *Client) Disconnect(ctx context.Context, id uint64) error {
	return c.do(ctx, http.MethodDelete, "/apis/connections/"+strconv.FormatUint(id, 10), nil, nil)
}

// Trace tells the path the connection of request would take.
func (c *Client) Trace(ctx context.Context, request TraceRequest) (Trace, error) {
	return ask[Trace](ctx, c, http.MethodPost, "/apis/routes/trace", request)
}

// Locate tells what is known of where the addresses of request are, by each as it is written, without waiting for the rest.
// The first public one has the databases downloaded.
func (c *Client) Locate(ctx context.Context, request LocateRequest) (map[string]Located, error) {
	return ask[map[string]Located](ctx, c, http.MethodPost, "/apis/geoip/locate", request)
}

// GeoIP is the state of the databases Locate, and the routes, ask.
func (c *Client) GeoIP(ctx context.Context) (GeoIP, error) {
	return ask[GeoIP](ctx, c, http.MethodGet, "/apis/geoip", nil)
}

// Servers are the servers a hop may name.
func (c *Client) Servers(ctx context.Context) ([]Server, error) {
	return ask[[]Server](ctx, c, http.MethodGet, "/apis/servers", nil)
}

// Lists are the states of the lists.
func (c *Client) Lists(ctx context.Context) ([]List, error) {
	return ask[[]List](ctx, c, http.MethodGet, "/apis/lists", nil)
}

// HostsFiles are the states of the hosts files, those of a resolver together, by its name.
func (c *Client) HostsFiles(ctx context.Context) ([]List, error) {
	return ask[[]List](ctx, c, http.MethodGet, "/apis/hosts-files", nil)
}

// RefreshList has the files of the list called name read again, and those of a URL downloaded again, which it does not
// wait for: Lists tells once they are.
func (c *Client) RefreshList(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodPost, "/apis/lists/"+url.PathEscape(name)+"/refresh", nil, nil)
}

// RefreshHostsFiles is RefreshList of the hosts files of the resolver called name.
func (c *Client) RefreshHostsFiles(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodPost, "/apis/hosts-files/"+url.PathEscape(name)+"/refresh", nil, nil)
}

// Reset has the traffic and the dials counted anew, from zero.
func (c *Client) Reset(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/apis/stats/reset", nil, nil)
}

// Metrics are the metrics in the text format of Prometheus, those of families alone when there are any. They are served
// at admin.metrics.listen of the configuration: ask a Client that New made of that address, which may be that of the API.
func (c *Client) Metrics(ctx context.Context, families ...string) ([]byte, error) {
	path := "/metrics"
	if len(families) > 0 {
		path += "?" + url.Values{"name[]": families}.Encode()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return nil, err
	}
	response, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errorOf(response)
	}
	text, err := io.ReadAll(io.LimitReader(response.Body, maxMetrics+1))
	if err == nil && len(text) > maxMetrics {
		err = fmt.Errorf("the metrics are longer than %d bytes", maxMetrics)
	}
	return text, err
}

// ask is do for an answer that is a T.
func ask[T any](ctx context.Context, c *Client, method, path string, body any) (T, error) {
	var answer T
	err := c.do(ctx, method, path, body, &answer)
	return answer, err
}

// do sends body, unless nil, as JSON, and reads the answer into answer, unless that is nil.
func (c *Client) do(ctx context.Context, method, path string, body, answer any) error {
	var content io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		content = bytes.NewReader(data)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.base+path, content)
	if err != nil {
		return err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		request.Header.Set("Authorization", "Bearer "+c.token)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return errorOf(response)
	}
	if answer == nil {
		return nil
	}
	if err := json.NewDecoder(response.Body).Decode(answer); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return fmt.Errorf("read the answer of the API: %w", err)
	}
	return nil
}

// errorOf is the error response tells: that of the API, or the text of what answers for it, as for an endpoint that is off.
func errorOf(response *http.Response) error {
	data, _ := io.ReadAll(io.LimitReader(response.Body, maxError))
	var told struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(data, &told) != nil || told.Error == "" {
		if told.Error = strings.TrimSpace(string(data)); told.Error == "" {
			told.Error = http.StatusText(response.StatusCode)
		}
	}
	return &Error{Code: response.StatusCode, Message: told.Error}
}
