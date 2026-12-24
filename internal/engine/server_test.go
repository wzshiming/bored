package engine

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bridge/chain"
)

// A hop that names a server goes through its URL, and the hop is counted by it.
func TestReloadDialsThroughNamedServer(test *testing.T) {
	// NO_PROXY of the environment would send the loopback target round the hop.
	previousNoProxy, previousOnlyProxy := chain.NoProxy, chain.OnlyProxy
	chain.NoProxy, chain.OnlyProxy = nil, nil
	test.Cleanup(func() { chain.NoProxy, chain.OnlyProxy = previousNoProxy, previousOnlyProxy })
	gatePort, gate := ttFreePort(test)
	gateURL := "http://" + gate
	app := newTestApp(test, &config.Config{
		Servers: []config.Server{{Name: "gate", URLs: config.Hop{gateURL}}, {Name: "all", URLs: config.Hop{"gate"}}},
		Proxies: []config.Proxy{testutil.Named("gate", ttHTTPProxy(gatePort, "")), testutil.Named("office", ttHTTPProxy(0, "office"))},
		Ways:    []config.Way{{Name: "office", Hops: []config.Hop{{"all"}}}},
	})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	target := ttHTTPTarget(test)
	if code, err := requestThrough(test, &url.URL{Scheme: "http", Host: app.ruleAddress("office")}, target.URL); err != nil || code != http.StatusOK {
		test.Fatalf("proxy response = %d, %v; want 200", code, err)
	}
	waitForSnapshot(test, app, func(snapshot statistics) bool {
		counted := map[string]bool{}
		for _, rule := range snapshot.Rules {
			counted[rule.Name] = rule.Stats.Total >= 1
			if rule.Name == "office" && (len(rule.Forward) != 1 || len(rule.Forward[0].URLs) != 1 || rule.Forward[0].URLs[0].URL != gateURL) {
				return false
			}
		}
		return counted["gate"] && counted["office"]
	})
}
