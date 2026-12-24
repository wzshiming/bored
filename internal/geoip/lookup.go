package geoip

import (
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
	// failedTTL is how long the answer of one database alone is reused, before the other is asked again.
	failedTTL = time.Minute
)

type entry struct {
	info    Info
	expires time.Time
}

// resolve reads both databases of l and caches the answer, unless l has been replaced meanwhile.
// When only one database can be read, the answer holds what the other one knows, and it is
// asked again sooner; when none can, there is none to cache.
func (r *Resolver) resolve(l *readers, addr netip.Addr) (Info, error) {
	r.mu.Lock()
	if r.readers == l {
		// Until this lookup ends, which tells anew.
		r.failed = false
	}
	r.mu.Unlock()

	country, cerr := l.country(addr)
	asn, aerr := l.asn(addr)
	info := Info{Country: country, ASN: asn}
	err := errors.Join(cerr, aerr)

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.readers != l {
		return info, err
	}
	r.failed = err != nil
	if cerr != nil && aerr != nil {
		return info, err
	}
	ttl := foundTTL
	if err != nil {
		ttl = failedTTL
	}
	if len(r.cache) >= cacheSize {
		r.evict()
	}
	r.cache[addr] = entry{info: info, expires: r.now().Add(ttl)}
	return info, err
}

// evict drops the expired answers, and then arbitrary others while the cache holds at least three quarters of
// cacheSize.
func (r *Resolver) evict() {
	now := r.now()
	maps.DeleteFunc(r.cache, func(_ netip.Addr, e entry) bool { return !now.Before(e.expires) })
	for addr := range r.cache {
		if len(r.cache) < cacheSize*3/4 {
			break
		}
		delete(r.cache, addr)
	}
}
