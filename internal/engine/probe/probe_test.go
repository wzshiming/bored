package probe

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"

	"github.com/wzshiming/bridge"
)

// recordingDialer dials from this machine, or fails with err unless nil, and counts its dials.
type recordingDialer struct {
	err   error
	dials int
}

func (d *recordingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.dials++
	if d.err != nil {
		return nil, d.err
	}
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

// A probe goes out by the way of its name, by what is applied, and by nothing that is not there. The way is built for each
// request, kept until its answer is read and dropped then, or once it fails.
func TestThrough(test *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		io.WriteString(writer, "target")
	}))
	defer target.Close()
	type key struct{}
	request, err := http.NewRequestWithContext(context.WithValue(test.Context(), key{}, "request"), http.MethodGet, target.URL, nil)
	if err != nil {
		test.Fatal(err)
	}
	prober := &Prober{}
	if _, err := prober.Through("office").RoundTrip(request); err == nil {
		test.Fatal("probe before a state: no error")
	}
	built := map[string]*recordingDialer{"office": {}, "closed": {err: syscall.ECONNREFUSED}}
	notBuilt := errors.New("not built")
	var contexts []context.Context
	prober.Configure(State{
		Ways: []string{"broken", "closed", "office"},
		Dialer: func(ctx context.Context, way string) (bridge.Dialer, error) {
			contexts = append(contexts, ctx)
			if dialer := built[way]; dialer != nil {
				return dialer, nil
			}
			return nil, notBuilt
		},
	})

	// Every request has a way and a connection of its own.
	transport := prober.Through("office")
	for i := range 2 {
		response, err := transport.RoundTrip(request)
		if err != nil {
			test.Fatal(err)
		}
		if len(contexts) != i+1 || built["office"].dials != i+1 {
			test.Fatalf("request %d: %d ways built and %d dials, want one of each for each request", i, len(contexts), built["office"].dials)
		}
		ctx := contexts[i]
		if ctx.Value(key{}) != "request" {
			test.Error("the way is not built for the ctx of the request")
		}
		if ctx.Err() != nil {
			test.Error("the way was dropped before the answer was read")
		}
		if body, err := io.ReadAll(response.Body); string(body) != "target" || err != nil {
			test.Fatalf("body = %q, %v", body, err)
		}
		response.Body.Close()
		if ctx.Err() == nil {
			test.Error("the way is kept once its answer was read")
		}
	}

	for _, scenario := range []struct {
		way, message string
		want         error
		// built is whether the way is built, and is to be dropped.
		built bool
	}{
		{way: "closed", want: syscall.ECONNREFUSED, built: true},
		{way: "broken", message: "way broken: not built", want: notBuilt, built: true},
		{way: "none", message: `way "none" does not exist`},
	} {
		contexts = nil
		response, err := prober.Through(scenario.way).RoundTrip(request)
		if err == nil {
			response.Body.Close()
			test.Fatalf("%s: no error", scenario.way)
		}
		if scenario.want != nil && !errors.Is(err, scenario.want) || !strings.HasPrefix(err.Error(), scenario.message) {
			test.Errorf("%s: %v, want %q, %v", scenario.way, err, scenario.message, scenario.want)
		}
		if built := len(contexts) == 1; built != scenario.built || built && contexts[0].Err() == nil {
			test.Errorf("%s: built %v, want %v, and dropped once it failed", scenario.way, built, scenario.built)
		}
	}
}
