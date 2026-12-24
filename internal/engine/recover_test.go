package engine

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/capture/capturetest"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/sections"
)

// ttFastRetries has the captures of app, which nothing was applied to yet, retry within milliseconds.
func ttFastRetries(app *testApp) {
	app.entries = entry.New(entry.Options{
		Retries: capture.Retries, Retry: app.reapply,
		Delays: entry.Delays{First: 10 * time.Millisecond, Longest: 40 * time.Millisecond, Stable: time.Minute},
	})
}

func TestTUNThatFailsToOpenStartsAgain(test *testing.T) {
	opener := &capturetest.TUNOpener{Err: errors.New("tt no route yet"), Failures: 2}
	app, _ := ttNewTUNApp(test, &config.Config{Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))}}, opener)
	ttFastRetries(app)
	ttStart(test, app)
	ttEnableTUN(test, app)
	// The first failure shows, with its attempt, until the retry 10 ms later.
	rule := ttRule(ttWaitStatus(test, app, func(status entry.Status) bool { return ttRule(status, sections.EntryTUN).Error != "" }), sections.EntryTUN)
	if rule.Running || rule.Attempt < 1 || !strings.HasPrefix(rule.Error, "TUN failed; retrying"+": ") || !strings.Contains(rule.Error, "tt no route yet") {
		test.Fatalf("status after a failed open = %+v, want a retry of %q", rule, "TUN failed; retrying")
	}
	ttWaitStatus(test, app, ttTUNRuns)
	if calls := opener.Calls(); calls != 3 {
		test.Fatalf("open calls = %d, want 3: two that failed and the one that worked", calls)
	}
	if rule := ttRule(app.Status(), sections.EntryTUN); rule.Attempt != 0 || rule.Error != "" {
		test.Fatalf("status once up = %+v, want no error", rule)
	}
}

func TestTUNThatDiesStartsAgain(test *testing.T) {
	die := make(chan struct{})
	var serves atomic.Int32
	opener := &capturetest.TUNOpener{}
	app, _ := ttNewTUNApp(test, &config.Config{Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))}}, opener)
	ttFastRetries(app)
	serve := app.serveTUN
	app.serveTUN = func(ctx context.Context, opts capture.Options) error {
		if serves.Add(1) > 1 {
			return serve(ctx, opts)
		}
		inner, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- serve(inner, opts) }()
		select {
		case <-die:
		case <-ctx.Done():
		}
		cancel()
		<-done
		return errors.New("tt device gone")
	}
	ttStart(test, app)
	ttEnableTUN(test, app)
	ttWaitStatus(test, app, ttTUNRuns)
	proxy := ttRuntimes(app)["alpha"]
	close(die)
	ttWaitUntil(test, "the TUN to be opened again", func() bool { return opener.Calls() >= 2 })
	ttWaitStatus(test, app, ttTUNRuns)
	if after := ttRuntimes(app); after["alpha"] != proxy {
		test.Fatal("the proxy restarted with the TUN that died")
	}
}

// TestACaptureThatRetriesLeavesTheOthersAlone fails the TUN again and again beside a TPROXY capture denied for want of
// privileges: only the TUN starts again, as trying TPROXY again would ask for the privileges each time.
func TestACaptureThatRetriesLeavesTheOthersAlone(test *testing.T) {
	opener, fake := &capturetest.TUNOpener{Err: errors.New("tt no route yet"), Failures: 4}, &capturetest.TProxy{Denied: true}
	conf := &config.Config{
		Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))},
		TUN:     config.TUN{Enabled: true}, TPROXY: config.TPROXY{Enabled: true},
	}
	app := ttNewTransparentApp(test, conf, opener, fake)
	ttFastRetries(app)
	if err := app.Reload(); !errors.Is(err, capture.ErrDenied) {
		test.Fatalf("reload = %v, want TPROXY denied", err)
	}
	proxy := ttRuntimes(app)["alpha"]
	status := ttWaitStatus(test, app, ttTUNRuns)
	if calls := opener.Calls(); calls != 5 {
		test.Fatalf("open calls = %d, want 5: four that failed and the one that worked", calls)
	}
	if runs, _, _ := fake.Counts(); runs != 1 {
		test.Fatalf("TPROXY was started %d times, want it left denied", runs)
	}
	rule := ttRule(status, sections.EntryTPROXY)
	if rule.Running || rule.Attempt != 0 || !strings.HasPrefix(rule.Error, "TPROXY denied; apply the config again to retry: ") {
		test.Fatalf("status of TPROXY = %+v, want it denied", rule)
	}
	if !ttRule(status, "alpha").Running || ttRuntimes(app)["alpha"] != proxy {
		test.Fatalf("status = %+v, want the proxy left running", status.Rules)
	}
	// Applying the config again does try it.
	if err := app.Reload(); !errors.Is(err, capture.ErrDenied) {
		test.Fatalf("reload = %v, want TPROXY denied again", err)
	}
	if runs, _, _ := fake.Counts(); runs != 2 {
		test.Fatalf("TPROXY was started %d times, want it tried again as the config is applied", runs)
	}
}
