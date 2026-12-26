package geoip

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/ways/route"
)

type fakeDB struct {
	mu    sync.Mutex
	calls int
	err   error
	// asnErr fails the AS database alone.
	asnErr  error
	block   chan struct{}
	country map[netip.Addr]string
}

func (f *fakeDB) resolver() *Resolver {
	r := NewResolver()
	r.set(Settings{CountrySource: "fake"}, f.readers())
	return r
}

func (f *fakeDB) readers() *readers {
	return &readers{
		country: func(addr netip.Addr) (string, error) {
			if f.block != nil {
				<-f.block
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			f.calls++
			return f.country[addr], f.err
		},
		asn: func(addr netip.Addr) (uint32, string, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if err := errors.Join(f.err, f.asnErr); err != nil {
				return 0, "", err
			}
			if f.country[addr] == "" {
				return 0, "", nil
			}
			return 15169, "GOOGLE", nil
		},
	}
}

func TestLookupLocal(t *testing.T) {
	f := &fakeDB{}
	r := f.resolver()
	for _, addr := range []string{"192.168.0.1", "::1"} {
		if location, err := r.Locate(context.Background(), netip.MustParseAddr(addr)); err != nil || location != (route.Location{Private: true}) {
			t.Fatalf("Locate(%s) = %+v, %v, want private", addr, location, err)
		}
	}
	if f.calls != 0 {
		t.Fatalf("database read %d times for local addresses", f.calls)
	}
}

func TestLookupFailedIsRetried(t *testing.T) {
	addr := netip.MustParseAddr("1.1.1.1")
	f := &fakeDB{err: errors.New("download failed")}
	r := f.resolver()

	if r.state != StateIdle {
		t.Fatal("the databases failed before a lookup")
	}
	if info, err := r.Resolve(context.Background(), addr); err == nil || info != (Info{}) || r.state != StateFailed {
		t.Fatalf("Resolve without the databases = %+v, %v", info, err)
	}

	f.err = nil
	f.country = map[netip.Addr]string{addr: "AU"}
	if info, err := r.Resolve(context.Background(), addr); err != nil || info.Country != "AU" || r.state != StateReady {
		t.Fatalf("Resolve once they are there = %+v, %v, want AU", info, err)
	}
}

// One database failing does not hide what the other knows; the answer is asked again sooner, and at once when the
// databases are configured again, as after a download.
func TestLookupPartial(t *testing.T) {
	addr := netip.MustParseAddr("1.1.1.1")
	for name, again := range map[string]func(r *Resolver, now *time.Time){
		"later":      func(_ *Resolver, now *time.Time) { *now = now.Add(failedTTL) },
		"configured": func(r *Resolver, _ *time.Time) { _ = r.Configure(r.settings) },
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeDB{asnErr: errors.New("asn download failed"), country: map[netip.Addr]string{addr: "AU"}}
			r := f.resolver()
			now := time.Now()
			r.now = func() time.Time { return now }

			if info, err := r.Resolve(context.Background(), addr); info != (Info{Country: "AU"}) || err == nil || err.Error() != "asn download failed" || r.state != StateFailed {
				t.Fatalf("Resolve = %+v, %v, want the country alone", info, err)
			}
			f.asnErr = nil
			if info, err := r.Resolve(context.Background(), addr); err != nil || info != (Info{Country: "AU"}) || f.calls != 1 {
				t.Fatalf("Resolve = %+v, %v after %d reads, want the answer kept for a while", info, err, f.calls)
			}
			again(r, &now)
			if info, err := r.Resolve(context.Background(), addr); err != nil || info.ASN != 15169 {
				t.Fatalf("Resolve after the retry = %+v, %v", info, err)
			}
		})
	}
}

func TestEvict(t *testing.T) {
	r := (&fakeDB{}).resolver()
	now := time.Now()
	r.now = func() time.Time { return now }
	for i := range cacheSize {
		addr := netip.AddrFrom4([4]byte{8, byte(i >> 16), byte(i >> 8), byte(i)})
		r.cache[addr] = kept[Info]{expires: now.Add(time.Hour)}
	}
	r.resolve(r.readers, netip.MustParseAddr("9.9.9.9"))
	if n := len(r.cache); n != cacheSize*3/4 {
		t.Fatalf("cache holds %d answers after eviction, want %d", n, cacheSize*3/4)
	}
	// The expired ones go alone when there are any.
	for i := range cacheSize - len(r.cache) {
		r.cache[netip.AddrFrom4([4]byte{11, byte(i >> 16), byte(i >> 8), byte(i)})] = kept[Info]{expires: now}
	}
	keep(r.cache, netip.MustParseAddr("9.9.9.8"), kept[Info]{expires: now.Add(time.Hour)}, now)
	if n := len(r.cache); n != cacheSize*3/4 {
		t.Fatalf("cache holds %d answers after eviction of the expired ones", n)
	}
	for addr, e := range r.cache {
		if !now.Before(e.expires) {
			t.Fatalf("the expired answer of %s was kept", addr)
		}
	}
}

func TestDisabled(t *testing.T) {
	r := NewResolver()
	addr := netip.MustParseAddr("8.8.8.8")
	if _, err := r.Resolve(context.Background(), addr); !errors.Is(err, ErrDisabled) {
		t.Fatalf("Resolve err = %v, want ErrDisabled", err)
	}
	if err := r.Configure(Settings{Disabled: true, CachePath: t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Resolve(context.Background(), addr); !errors.Is(err, ErrDisabled) {
		t.Fatalf("Resolve err = %v, want ErrDisabled", err)
	}
}

func TestConfigure(t *testing.T) {
	addr := netip.MustParseAddr("8.8.8.8")
	f := &fakeDB{country: map[netip.Addr]string{addr: "US"}}
	r := f.resolver()
	if _, err := r.Resolve(context.Background(), addr); err != nil || len(r.cache) != 1 {
		t.Fatalf("Resolve err = %v, cache holds %d answers", err, len(r.cache))
	}

	cache := t.TempDir()
	settings := Settings{DownloadPath: t.TempDir(), CachePath: cache}
	if err := r.Configure(settings); err != nil {
		t.Fatal(err)
	}
	if r.settings != settings {
		t.Fatalf("settings = %+v", r.settings)
	}
	l := r.readers
	// New databases drop the old answers.
	if len(r.cache) != 0 {
		t.Fatalf("cache kept %d answers", len(r.cache))
	}
	// The same settings keep the databases.
	if err := r.Configure(settings); err != nil || r.readers != l {
		t.Fatalf("Configure with the same settings replaced the databases (err %v)", err)
	}
	// An answer from replaced databases is not cached.
	r.resolve(f.readers(), addr)
	if len(r.cache) != 0 {
		t.Fatal("answer of replaced databases was cached")
	}
	if err := r.Configure(Settings{CountrySource: "nope", CachePath: cache}); err == nil {
		t.Fatal("unknown source accepted")
	}
	if r.readers != l {
		t.Fatal("failed Configure replaced the databases")
	}
}
