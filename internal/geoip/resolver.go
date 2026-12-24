package geoip

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// readers read one configuration's databases: the country one and the AS one.
type readers struct {
	country func(netip.Addr) (string, error)
	asn     func(netip.Addr) (uint32, error)
}

// Resolver looks addresses up and remembers the answers. It is disabled until
// Configure enables it.
type Resolver struct {
	now func() time.Time
	// queryHost asks DNS; tests replace it before use.
	queryHost func(ctx context.Context, host string) ([]netip.Addr, error)

	// mu guards the fields below.
	mu       sync.Mutex
	settings Settings
	readers  *readers
	// failed tells that the last lookup could not read a database.
	failed bool
	cache  map[netip.Addr]entry
}

// NewResolver returns a disabled Resolver; Configure turns it on.
func NewResolver() *Resolver {
	return &Resolver{
		now:       time.Now,
		queryHost: systemQueryHost,
		settings:  Settings{Disabled: true},
		cache:     make(map[netip.Addr]entry),
	}
}

// Configure switches to the databases s names. Unchanged databases keep
// their loaded data and answers, but forget the answers once one failed, as the
// databases may have been downloaded since; changed ones drop both.
func (r *Resolver) Configure(s Settings) error {
	r.mu.Lock()
	sameDBs := r.settings.databases() == s.databases()
	if sameDBs {
		r.settings = s
		if r.failed {
			r.failed = false
			clear(r.cache)
		}
	}
	r.mu.Unlock()
	if sameDBs {
		return nil
	}
	var l *readers
	if !s.Disabled {
		var err error
		l, err = s.open()
		if err != nil {
			return err
		}
	}
	r.set(s, l)
	return nil
}

func (r *Resolver) set(s Settings, l *readers) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.settings = s
	r.readers = l
	r.failed = false
	clear(r.cache)
}
