package engine

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/engine/outbound"
	"github.com/wzshiming/bored/internal/lib/capture/capturetest"
	"github.com/wzshiming/bored/internal/lib/entry"

	systun "github.com/wzshiming/tun"
	"gopkg.in/yaml.v3"
)

// testApp is a runtime with what a program around it does: it keeps the configuration, and applies it at a reload.
type testApp struct {
	*Engine
	store *testStore
	// bypassed records what escapes the TUN, of a runtime of ttNewTUNApp.
	bypassed *ttBypassRecorder
}

// newTestApp returns the runtime of conf, stopped when the test or the benchmark ends.
func newTestApp(tb testing.TB, conf *config.Config) *testApp {
	tb.Helper()
	store := &testStore{dir: tb.TempDir()}
	if err := store.Save(conf); err != nil {
		tb.Fatal(err)
	}
	app := &testApp{Engine: New(store.dir), store: store}
	// The captures are fakes, which leave the machine as it is and take no socket.
	app.tproxy = &capturetest.TProxy{}
	app.openTUN = func(context.Context, systun.Config) (*systun.Device, error) {
		return nil, errors.New("the test opens no TUN")
	}
	app.sockets.Adapt = func(syscall.Conn, string, netip.AddrPort, outbound.Escapes) error { return nil }
	go app.metrics.Run(app.ctx)
	tb.Cleanup(func() {
		app.Stop()
		app.Wait()
	})
	return app
}

// Reload applies the stored configuration.
func (app *testApp) Reload() error { return app.ApplyFile(app.store.path()) }

// set changes the stored configuration and applies it; what becomes of a capture that fails is for the status to tell.
func (app *testApp) set(tb testing.TB, change func(*config.Config)) error {
	tb.Helper()
	conf, err := app.store.Load()
	if err != nil {
		tb.Fatal(err)
	}
	change(conf)
	if err := app.store.Save(conf); err != nil {
		tb.Fatal(err)
	}
	return app.Reload()
}

// Status is the state of what runs, as the API tells it.
func (app *testApp) Status() entry.Status { return entry.StatusOf(app.entries.Rules()) }

// ruleAddress is the address the proxy or the forward called name listens on, for this machine to dial; empty for none.
func (app *testApp) ruleAddress(name string) string {
	for _, rule := range app.entries.Rules() {
		if rule.Name == name {
			return rule.DisplayAddress()
		}
	}
	return ""
}

// testStore keeps a configuration as YAML, as a program around the runtime does.
type testStore struct{ dir string }

func (s *testStore) path() string { return filepath.Join(s.dir, "config.yaml") }

func (s *testStore) Save(conf *config.Config) error {
	data, err := yaml.Marshal(conf)
	if err != nil {
		return err
	}
	return s.SaveRaw(data)
}

func (s *testStore) SaveRaw(data []byte) error { return os.WriteFile(s.path(), data, 0o600) }

func (s *testStore) Load() (*config.Config, error) { return config.Load(s.path()) }
