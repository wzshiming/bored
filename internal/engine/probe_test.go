package engine

import (
	"errors"
	"io"
	"net/http"
	"syscall"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bridge/chain"
)

// A probe goes out by a way with its routes, and is counted for no proxy of the way.
func TestProbeTransport(test *testing.T) {
	previousNoProxy, previousOnlyProxy := chain.NoProxy, chain.OnlyProxy
	chain.NoProxy, chain.OnlyProxy = nil, nil
	test.Cleanup(func() { chain.NoProxy, chain.OnlyProxy = previousNoProxy, previousOnlyProxy })
	gatePort, gate := ttFreePort(test)
	app := newTestApp(test, &config.Config{
		Servers: []config.Server{{Name: "gate", URLs: config.Hop{"http://" + gate}}, {Name: "all", URLs: config.Hop{"gate"}}},
		Proxies: []config.Proxy{testutil.Named("gate", ttHTTPProxy(gatePort, "")), testutil.Named("office", ttHTTPProxy(0, "office"))},
		Ways: []config.Way{
			{Name: "office", Hops: []config.Hop{{"all"}}},
			{Name: "closed", Routes: []config.Route{{Match: routeMatch("port", "1"), Action: config.ActionDirect}, {Action: config.ActionReject}}},
		},
	})
	target := ttHTTPTarget(test)
	get := func(way string) (string, error) {
		response, err := (&http.Client{Transport: app.prober.Through(way)}).Get(target.URL)
		if err != nil {
			return "", err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		return string(body), err
	}
	if _, err := get("office"); err == nil {
		test.Fatal("probe before the first reload: no error")
	}
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	for range 2 {
		if body, err := get("office"); err != nil || body != "target" {
			test.Fatalf("probe by the way office = %q, %v", body, err)
		}
	}
	// The routes of a way take its probes as they take the connections of its proxies.
	if _, err := get("closed"); !errors.Is(err, syscall.ECONNREFUSED) {
		test.Fatalf("probe by a way whose routes reject it: %v, want it refused", err)
	}
	// The probes by the way went through the gate, and none was counted for the office.
	snapshot := waitForSnapshot(test, app, func(snapshot statistics) bool {
		for _, rule := range snapshot.Rules {
			if rule.Name == "gate" {
				return rule.Stats.Total >= 2
			}
		}
		return false
	})
	for _, rule := range snapshot.Rules {
		if rule.Name == "office" && rule.Stats.Total != 0 {
			test.Fatalf("office counted %d probes", rule.Stats.Total)
		}
	}
	// No way has the name of a proxy or a server.
	for _, way := range []string{"none", "gate", "all"} {
		if _, err := get(way); err == nil {
			test.Errorf("probe by the way %s, which is not there: no error", way)
		}
	}
}
