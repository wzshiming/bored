package geoip

import (
	"context"
	"maps"
	"net/netip"
	"sync"
	"time"
)

// readers read one configuration's databases: the country one and the AS one.
type readers struct {
	country func(netip.Addr) (string, error)
	asn     func(netip.Addr) (uint32, string, error)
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
	// state is that of the databases by the last lookup, and err why it could not read one, for StateFailed.
	state State
	err   error
	cache map[netip.Addr]kept[Info]
	// configured is when the databases were last told to be the same, see resolve.
	configured time.Time
}

// NewResolver returns a disabled Resolver; Configure turns it on.
func NewResolver() *Resolver {
	return &Resolver{
		now:       time.Now,
		queryHost: systemQueryHost,
		settings:  Settings{Disabled: true},
		state:     StateDisabled,
		cache:     make(map[netip.Addr]kept[Info]),
	}
}

// Configure switches to the databases s names. Unchanged databases keep
// their loaded data and answers, but forget the answers that failed, as the
// databases may have been downloaded since; changed ones drop both.
func (r *Resolver) Configure(s Settings) error {
	r.mu.Lock()
	sameDBs := r.settings.databases() == s.databases()
	if sameDBs {
		r.settings = s
		if r.state == StateFailed {
			r.state, r.err = StateIdle, nil
		}
		maps.DeleteFunc(r.cache, func(_ netip.Addr, k kept[Info]) bool { return k.err != nil })
		r.configured = r.now()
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
	r.state, r.err = StateIdle, nil
	if l == nil {
		r.state = StateDisabled
	}
	clear(r.cache)
}

// enabled reports whether IP location is on.
func (r *Resolver) enabled() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.readers != nil
}
