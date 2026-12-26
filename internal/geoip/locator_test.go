package geoip

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/lib/testutil"
)

// testLocator is a Locator by a fakeDB, whose download is told by loading and failure.
type testLocator struct {
	*Locator
	needed  atomic.Int32
	loading atomic.Bool
	failure atomic.Value
}

func newLocator(t *testing.T, r *Resolver, resolve func(context.Context, string) ([]netip.Addr, error)) *testLocator {
	t.Helper()
	l := &testLocator{}
	l.failure.Store("")
	l.Locator = NewLocator(r, LocatorOptions{
		Need:      func() { l.needed.Add(1) },
		Downloads: func() (bool, string) { return l.loading.Load(), l.failure.Load().(string) },
		Resolve:   resolve,
	})
	l.queryAddr = func(context.Context, netip.Addr) ([]string, error) { return nil, errors.New("no names") }
	t.Cleanup(l.Close)
	return l
}

func (l *testLocator) one(t *testing.T, request LocateRequest) Located {
	t.Helper()
	all, err := l.Locate(request)
	if err != nil || len(all) != 1 {
		t.Fatalf("Locate(%+v) = %+v, %v, want one", request, all, err)
	}
	return all[request.Addresses[0]]
}

// eventually asks until the answer is want.
func (l *testLocator) eventually(t *testing.T, request LocateRequest, want Located) {
	t.Helper()
	testutil.Eventually(t, 10*time.Second, fmt.Sprintf("%+v", want), func() bool {
		return reflect.DeepEqual(l.one(t, request), want)
	})
}

var google = Info{Country: "US", ASN: 15169, Org: "GOOGLE"}

func TestLocatorAnswersAtOnce(t *testing.T) {
	addr := netip.MustParseAddr("8.8.8.8")
	f := &fakeDB{country: map[netip.Addr]string{addr: "US"}, block: make(chan struct{})}
	l := newLocator(t, f.resolver(), nil)
	slow := make(chan struct{})
	l.queryAddr = func(ctx context.Context, _ netip.Addr) ([]string, error) {
		select {
		case <-slow:
		case <-ctx.Done():
		}
		return []string{"DNS.google.", "dns.google", "no name"}, nil
	}

	// What is not public needs no database, and what is neither an address nor a name to resolve is left out.
	all, err := l.Locate(LocateRequest{Addresses: []string{"::ffff:10.0.0.1", "x.example", "1.2.3.4:80", "a b", ""}, Resolve: []string{"a b", ""}})
	if want := map[string]Located{"::ffff:10.0.0.1": {Status: StatusFound, IP: "10.0.0.1", Private: true}}; err != nil || !reflect.DeepEqual(all, want) {
		t.Fatalf("Locate = %+v, %v, want %+v", all, err, want)
	}
	if n := l.needed.Load(); n != 0 || l.Databases() != (Databases{State: StateIdle}) {
		t.Fatalf("the databases were needed %d times, and are %+v", n, l.Databases())
	}

	request := LocateRequest{Addresses: []string{"8.8.8.8"}, Names: true}
	if got, want := l.one(t, request), (Located{Status: StatusPending, IP: "8.8.8.8", NamesPending: true}); !reflect.DeepEqual(got, want) {
		t.Fatalf("Locate = %+v, want %+v", got, want)
	}
	if l.needed.Load() != 1 {
		t.Fatal("a public address does not have the databases downloaded")
	}
	testutil.Eventually(t, 5*time.Second, "the state loading", func() bool { return l.Databases().State == StateLoading })
	// Reverse DNS holds back no location.
	close(f.block)
	l.eventually(t, request, Located{Status: StatusFound, IP: "8.8.8.8", Info: google, NamesPending: true})
	if l.Databases() != (Databases{State: StateReady}) {
		t.Fatalf("Databases = %+v", l.Databases())
	}
	close(slow)
	l.eventually(t, request, Located{Status: StatusFound, IP: "8.8.8.8", Info: google, Names: []string{"dns.google"}})

	if _, err := l.Locate(LocateRequest{Addresses: make([]string, maxAddresses+1)}); err == nil {
		t.Fatal("too many addresses were taken")
	}
}

func TestLocatorResolvesTheNamesItMay(t *testing.T) {
	addr := netip.MustParseAddr("8.8.8.8")
	f := &fakeDB{country: map[netip.Addr]string{addr: "US"}}
	l := newLocator(t, f.resolver(), func(ctx context.Context, host string) ([]netip.Addr, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("a resolution has no deadline")
		}
		switch host {
		case "dns.example":
			return []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("::ffff:8.8.8.8")}, nil
		case "none.example":
			return nil, nil
		}
		return nil, errors.New("no such host")
	})
	ask := func(host string) LocateRequest {
		return LocateRequest{Addresses: []string{host}, Resolve: []string{host}}
	}
	l.eventually(t, ask("DNS.example."), Located{Status: StatusFound, IP: "8.8.8.8", Info: google, Resolved: []string{"10.0.0.1", "8.8.8.8"}})
	l.eventually(t, ask("none.example"), Located{Status: StatusFailed, Error: "the name has no address"})
	l.eventually(t, ask("nx.example"), Located{Status: StatusFailed, Error: "no such host"})
	if all, err := l.Locate(LocateRequest{Addresses: []string{"dns.example"}}); err != nil || len(all) != 0 {
		t.Fatalf("a name that may not be resolved = %+v, %v", all, err)
	}
}

func TestLocatorWaitsForTheDownloads(t *testing.T) {
	addr := netip.MustParseAddr("8.8.8.8")
	f := &fakeDB{err: errors.New("not there")}
	l := newLocator(t, f.resolver(), nil)
	l.loading.Store(true)
	request := LocateRequest{Addresses: []string{"8.8.8.8"}}
	for range 3 {
		if got := l.one(t, request); got.Status != StatusPending || got.Error != "" || l.Databases() != (Databases{State: StateLoading}) {
			t.Fatalf("Locate while they are downloaded = %+v, %+v", got, l.Databases())
		}
		testutil.Eventually(t, 5*time.Second, "the lookup", func() bool { _, ok := l.geo.known(addr); return ok })
	}
	l.loading.Store(false)
	if got, want := l.one(t, request), (Located{Status: StatusFailed, IP: "8.8.8.8", Error: "not there\nnot there"}); !reflect.DeepEqual(got, want) {
		t.Fatalf("Locate = %+v, want %+v", got, want)
	}
	l.failure.Store("the download failed")
	if got, want := l.one(t, request), (Located{Status: StatusFailed, IP: "8.8.8.8", Error: "the download failed"}); !reflect.DeepEqual(got, want) {
		t.Fatalf("Locate = %+v, want %+v", got, want)
	}
	if got, want := l.Databases(), (Databases{State: StateFailed, Error: "the download failed"}); got != want {
		t.Fatalf("Databases = %+v, want %+v", got, want)
	}

	// Once they were downloaded, a lookup may still fail by the files of before: it is made again, and told as pending.
	l.failure.Store("")
	if err := l.geo.Configure(l.geo.settings); err != nil {
		t.Fatal(err)
	}
	if got := l.one(t, request); got.Status != StatusPending {
		t.Fatalf("Locate after the download = %+v", got)
	}
	testutil.Eventually(t, 5*time.Second, "the lookup", func() bool { return l.Databases().State == StateFailed })
	if got := l.one(t, request); got.Status != StatusPending {
		t.Fatalf("Locate after a lookup that may be of before = %+v", got)
	}
	f.mu.Lock()
	f.err, f.asnErr, f.country = nil, errors.New("no ASN"), map[netip.Addr]string{addr: "US"}
	f.mu.Unlock()
	l.eventually(t, request, Located{Status: StatusFound, IP: "8.8.8.8", Info: Info{Country: "US"}, Error: "no ASN"})
}

// Asking for many again and again starts no more lookups than there are lines for, and what waits is bounded.
func TestLocatorBoundsItsLookups(t *testing.T) {
	f := &fakeDB{block: make(chan struct{})}
	var running, most, asked atomic.Int32
	wait := func(ctx context.Context) {
		n := running.Add(1)
		defer running.Add(-1)
		for old := most.Load(); n > old && !most.CompareAndSwap(old, n); old = most.Load() {
		}
		asked.Add(1)
		<-ctx.Done()
	}
	l := newLocator(t, f.resolver(), func(ctx context.Context, _ string) ([]netip.Addr, error) { wait(ctx); return nil, ctx.Err() })
	l.queryAddr = func(ctx context.Context, _ netip.Addr) ([]string, error) { wait(ctx); return nil, ctx.Err() }
	for round := range 8 {
		request := LocateRequest{Names: true}
		for i := range maxAddresses / 2 {
			host := fmt.Sprintf("h%d-%d.example", round, i)
			request.Addresses = append(request.Addresses, fmt.Sprintf("8.%d.%d.8", round, i), host)
			request.Resolve = append(request.Resolve, host)
		}
		for range 5 {
			if _, err := l.Locate(request); err != nil {
				t.Fatal(err)
			}
		}
	}
	testutil.Eventually(t, 5*time.Second, "the lookups", func() bool { return running.Load() == 16 })
	l.mu.Lock()
	for kind, line := range l.lines {
		if len(line.waiting) != lineSize || line.busy != line.workers {
			t.Errorf("%d tasks of the kind %d wait for %d workers", len(line.waiting), kind, line.busy)
		}
	}
	l.mu.Unlock()
	close(f.block)
	l.Close()
	if asked.Load() != 16 || most.Load() != 16 || running.Load() != 0 {
		t.Fatalf("%d lookups, %d at once, %d after Close", asked.Load(), most.Load(), running.Load())
	}
	if _, err := l.Locate(LocateRequest{Addresses: []string{"9.9.9.9"}, Names: true}); err != nil || l.lines[taskNames].busy != 0 {
		t.Fatalf("a lookup started after Close, %v", err)
	}
}

func TestLocatorFollowsTheSettings(t *testing.T) {
	addr := netip.MustParseAddr("8.8.8.8")
	before := &fakeDB{country: map[netip.Addr]string{addr: "US"}, block: make(chan struct{})}
	l := newLocator(t, before.resolver(), nil)
	request := LocateRequest{Addresses: []string{"8.8.8.8"}}
	l.one(t, request)
	testutil.Eventually(t, 5*time.Second, "the lookup", func() bool { return l.Databases().State == StateLoading })
	// The answer of the databases before is dropped, though it comes after.
	l.geo.set(Settings{CountrySource: "other"}, (&fakeDB{country: map[netip.Addr]string{addr: "CA"}}).readers())
	close(before.block)
	l.eventually(t, request, Located{Status: StatusFound, IP: "8.8.8.8", Info: Info{Country: "CA", ASN: 15169, Org: "GOOGLE"}})

	if err := l.geo.Configure(Settings{Disabled: true}); err != nil {
		t.Fatal(err)
	}
	needed := l.needed.Load()
	if all, err := l.Locate(LocateRequest{Addresses: []string{"8.8.8.8", "10.0.0.1"}, Names: true}); err != nil || len(all) != 0 || l.needed.Load() != needed {
		t.Fatalf("Locate while it is off = %+v, %v", all, err)
	}
	if l.Databases() != (Databases{State: StateDisabled}) {
		t.Fatalf("Databases = %+v", l.Databases())
	}
}

// The error of a lookup that failed is not told while the next one is under way.
func TestLocatorTellsNoErrorWhileItLoads(t *testing.T) {
	f := &fakeDB{err: errors.New("not there")}
	l := newLocator(t, f.resolver(), nil)
	l.one(t, LocateRequest{Addresses: []string{"8.8.8.8"}})
	testutil.Eventually(t, 5*time.Second, "the failure", func() bool {
		return l.Databases() == Databases{State: StateFailed, Error: "not there\nnot there"}
	})
	f.mu.Lock()
	f.block = make(chan struct{})
	f.mu.Unlock()
	defer close(f.block)
	l.one(t, LocateRequest{Addresses: []string{"9.9.9.9"}})
	testutil.Eventually(t, 5*time.Second, "the state loading", func() bool { return l.Databases().State == StateLoading })
	if got, want := l.Databases(), (Databases{State: StateLoading}); got != want {
		t.Fatalf("Databases = %+v, want %+v", got, want)
	}
}

// Close does not wait for a query of reverse DNS that goes on though its context ended.
func TestLocatorCloseAbandonsReverseDNS(t *testing.T) {
	l := newLocator(t, (&fakeDB{}).resolver(), nil)
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	l.queryAddr = abandoning(func(context.Context, netip.Addr) ([]string, error) {
		close(entered)
		<-release
		return nil, nil
	})
	l.one(t, LocateRequest{Addresses: []string{"10.0.0.1"}, Names: true})
	<-entered
	closed := make(chan struct{})
	go func() { l.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close waits for the query")
	}
}

// Many ask at once while the settings change and it closes.
func TestLocatorConcurrently(t *testing.T) {
	f := &fakeDB{}
	l := newLocator(t, f.resolver(), func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("9.9.9.9")}, nil
	})
	done := make(chan struct{})
	for range 4 {
		go func() {
			defer func() { done <- struct{}{} }()
			for i := range 200 {
				_, _ = l.Locate(LocateRequest{Addresses: []string{fmt.Sprintf("8.8.8.%d", i), "a.example"}, Resolve: []string{"a.example"}, Names: true})
				l.Databases()
			}
		}()
	}
	for range 50 {
		_ = l.geo.Configure(Settings{Disabled: true})
		l.geo.set(Settings{CountrySource: "fake"}, f.readers())
	}
	l.Close()
	for range 4 {
		<-done
	}
}
