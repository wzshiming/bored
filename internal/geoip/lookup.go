package geoip

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"time"
)

const (
	// cacheSize bounds the answers kept in memory.
	cacheSize = 8192
	// foundTTL is how long an answer is reused; the databases change at most daily.
	foundTTL = time.Hour
	// failedTTL is how long an answer is reused when a database could not be read, before that is asked again.
	failedTTL = time.Minute
)

// kept is an answer that is reused until it expires. err is why it, or a part of it, is missing.
type kept[T any] struct {
	value   T
	err     error
	expires time.Time
}

// keep adds answer to cache, making room in it first: it drops the expired answers, and then arbitrary others while the
// cache holds at least three quarters of cacheSize.
func keep[K comparable, T any](cache map[K]kept[T], key K, answer kept[T], now time.Time) {
	if len(cache) >= cacheSize {
		maps.DeleteFunc(cache, func(_ K, k kept[T]) bool { return !now.Before(k.expires) })
		for key := range cache {
			if len(cache) < cacheSize*3/4 {
				break
			}
			delete(cache, key)
		}
	}
	cache[key] = answer
}

// resolve reads both databases of l and caches the answer, unless l has been replaced meanwhile.
// When only one database can be read, the answer holds what the other one knows. One that failed is asked again
// sooner. It is not cached when the databases were configured again since checkInterval before the lookup, as it may be
// that of the files from before.
func (r *Resolver) resolve(l *readers, addr netip.Addr) (Info, error) {
	r.mu.Lock()
	start := r.now()
	if r.readers == l && r.state != StateReady {
		// Until this lookup ends, which tells anew.
		r.state, r.err = StateLoading, nil
	}
	r.mu.Unlock()

	country, cerr := l.country(addr)
	asn, org, aerr := l.asn(addr)
	info := Info{Country: country, ASN: asn, Org: org}
	err := errors.Join(cerr, aerr)

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.readers != l {
		return info, err
	}
	r.state, r.err = StateReady, err
	ttl := foundTTL
	if err != nil {
		r.state, ttl = StateFailed, failedTTL
		if start.Before(r.configured.Add(checkInterval)) {
			return info, err
		}
	}
	now := r.now()
	keep(r.cache, addr, kept[Info]{info, err, now.Add(ttl)}, now)
	return info, err
}

// known returns the cached answer for addr, a public address.
func (r *Resolver) known(addr netip.Addr) (answer kept[Info], ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	answer, ok = r.cache[addr]
	return answer, ok && r.now().Before(answer.expires)
}

// learn has known tell addr, whether the databases can be read or not, unless ctx ends or the databases are replaced.
func (r *Resolver) learn(ctx context.Context, addr netip.Addr) {
	for {
		r.mu.Lock()
		l := r.readers
		r.mu.Unlock()
		if l == nil {
			return
		}
		_, _ = r.resolve(l, addr)
		r.mu.Lock()
		wait := r.configured.Add(checkInterval).Sub(r.now())
		r.mu.Unlock()
		if _, ok := r.known(addr); ok || wait <= 0 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
