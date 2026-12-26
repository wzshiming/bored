package geoip

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	// maxAddresses bounds one request.
	maxAddresses = 512
	// lineSize bounds what waits in a line; more is left out, and joins it when it is asked for again.
	lineSize = 1024
	// nameTTL is how long the answer of a DNS query is reused, and nameFailedTTL that of one that failed.
	nameTTL       = 5 * time.Minute
	nameFailedTTL = time.Minute
	// maxNames bounds the addresses kept of a name, and the names of an address.
	maxNames = 8
)

// Status says whether an address is located.
type Status string

const (
	// StatusFound means the answer is there; its fields are empty when the databases have no record of the address.
	StatusFound Status = "found"
	// StatusPending means it is being looked up, or the databases are being downloaded: it is to be asked for again.
	StatusPending Status = "pending"
	// StatusFailed means the databases could not be read, or the name not be resolved, as Error tells. It is tried again
	// once it is asked for after a while.
	StatusFailed Status = "failed"
)

// State is how far the databases are.
type State string

const (
	// StateDisabled means IP location is turned off.
	StateDisabled State = "disabled"
	// StateIdle means no address was looked up yet.
	StateIdle State = "idle"
	// StateLoading means they are being downloaded, or read for the first time.
	StateLoading State = "loading"
	// StateReady means the last lookup read them.
	StateReady State = "ready"
	// StateFailed means one could not be downloaded or read.
	StateFailed State = "failed"
)

// Databases is the state of the databases.
type Databases struct {
	State State `json:"state"`
	// Error is why, for StateFailed.
	Error string `json:"error,omitempty"`
}

// LocateRequest is what to locate.
type LocateRequest struct {
	// Addresses are IP addresses and host names, without a port.
	Addresses []string `json:"addresses"`
	// Resolve are the host names that may be resolved, on this machine, whatever Settings.ResolveNames tells. The others
	// are left out of the answer.
	Resolve []string `json:"resolve,omitempty"`
	// Names has the names of the IP addresses looked up in reverse DNS.
	Names bool `json:"names,omitempty"`
}

// Located is what is known of an address.
type Located struct {
	Status Status `json:"status"`
	// IP is the address the answer is of: for a host name the first public one it resolved to, or else the first.
	IP string `json:"ip,omitempty"`
	// Private tells that IP is not routed on the Internet, and so has no location.
	Private bool `json:"private,omitempty"`
	Info
	// Resolved are the addresses a host name resolved to.
	Resolved []string `json:"resolved,omitempty"`
	// Names are those reverse DNS tells of an IP address, and NamesPending that it did not answer yet, whatever Status is.
	Names        []string `json:"names,omitempty"`
	NamesPending bool     `json:"names_pending,omitempty"`
	// Error is why the location, or a part of it, is missing.
	Error string `json:"error,omitempty"`
}

// LocatorOptions are what a Locator goes by.
type LocatorOptions struct {
	// Need has the databases downloaded, unless they are already.
	Need func()
	// Downloads tells whether one is being downloaded, and why the last download of one failed, empty when none did.
	Downloads func() (loading bool, failure string)
	// Resolve resolves a host name to real addresses.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
}

// Locator answers what is known of addresses without waiting, and looks up the rest in the background, by the databases
// of a Resolver.
type Locator struct {
	geo     *Resolver
	options LocatorOptions
	// queryAddr asks reverse DNS; tests replace it before use.
	queryAddr func(ctx context.Context, addr netip.Addr) ([]string, error)

	ctx     context.Context
	cancel  context.CancelFunc
	running sync.WaitGroup

	// mu guards the fields below.
	mu     sync.Mutex
	closed bool
	// pending is what waits in a line or is being looked up.
	pending map[task]bool
	lines   [3]line
	// cache holds what DNS answered; the locations are in that of the Resolver.
	cache map[task]kept[answer]
}

// The kinds of a task, each with a line of its own, so that none waits for one that is slower.
const (
	taskLocation = iota
	taskHost
	taskNames
)

// task is a lookup: of the location or the names of addr, or of the addresses of host.
type task struct {
	kind int
	addr netip.Addr
	host string
}

// answer is what DNS tells of the host or the address of a task.
type answer struct {
	addrs []netip.Addr
	names []string
}

// line are the tasks of a kind that wait, which up to workers goroutines take, busy of them now.
type line struct {
	waiting       []task
	busy, workers int
}

// NewLocator returns a Locator by the databases of geo, until Close.
func NewLocator(geo *Resolver, options LocatorOptions) *Locator {
	l := &Locator{
		geo: geo, options: options, queryAddr: systemQueryAddr,
		pending: map[task]bool{}, cache: map[task]kept[answer]{},
		lines: [3]line{taskLocation: {workers: 1}, taskHost: {workers: 8}, taskNames: {workers: 8}},
	}
	l.ctx, l.cancel = context.WithCancel(context.Background())
	return l
}

// Close ends the lookups and waits for them; none starts after.
func (l *Locator) Close() {
	l.mu.Lock()
	l.closed = true
	for i := range l.lines {
		l.lines[i].waiting = nil
	}
	l.mu.Unlock()
	l.cancel()
	l.running.Wait()
}

// Databases returns the state of the databases.
func (l *Locator) Databases() Databases {
	l.geo.mu.Lock()
	state, err := l.geo.state, l.geo.err
	l.geo.mu.Unlock()
	if state == StateDisabled || state == StateReady {
		return Databases{State: state}
	}
	loading, failure := l.options.Downloads()
	switch {
	case loading:
		return Databases{State: StateLoading}
	case failure != "":
		return Databases{State: StateFailed, Error: failure}
	case err != nil:
		return Databases{State: state, Error: err.Error()}
	}
	return Databases{State: state}
}

// Locate returns what is known of the addresses of request, by each as it is written. What is no address, and no name that
// may be resolved, is left out, as everything is while IP location is turned off.
func (l *Locator) Locate(request LocateRequest) (map[string]Located, error) {
	if len(request.Addresses) > maxAddresses {
		return nil, fmt.Errorf("at most %d addresses are located at once", maxAddresses)
	}
	all := make(map[string]Located, len(request.Addresses))
	if !l.geo.enabled() {
		return all, nil
	}
	resolve := make(map[string]bool, len(request.Resolve))
	for _, host := range request.Resolve {
		resolve[normalizeHost(host)] = true
	}
	// The first public address has the databases downloaded.
	downloads := sync.OnceValues(func() (bool, string) {
		l.options.Need()
		return l.options.Downloads()
	})
	for _, raw := range request.Addresses {
		if addr, err := netip.ParseAddr(raw); err == nil {
			addr = addr.Unmap().WithZone("")
			located := l.locate(addr, downloads)
			if request.Names && namable(addr) {
				names, ok := l.known(task{kind: taskNames, addr: addr})
				located.Names, located.NamesPending = names.value.names, !ok
			}
			all[raw] = located
		} else if host := normalizeHost(raw); resolve[host] && ValidHost(host) {
			all[raw] = l.locateHost(host, downloads)
		}
	}
	return all, nil
}

// locate returns what is known of addr.
func (l *Locator) locate(addr netip.Addr, downloads func() (bool, string)) Located {
	located := Located{Status: StatusFound, IP: addr.String()}
	if !Public(addr) {
		located.Private = true
		return located
	}
	loading, failure := downloads()
	known, ok := l.geo.known(addr)
	if !ok {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.ask(task{kind: taskLocation, addr: addr})
		located.Status = StatusPending
		return located
	}
	located.Info = known.value
	switch {
	case known.err == nil:
	case loading:
		located.Status = StatusPending
	default:
		// Why there is no database, rather than that there is none.
		located.Error = cmp.Or(failure, known.err.Error())
		if known.value == (Info{}) {
			located.Status = StatusFailed
		}
	}
	return located
}

// locateHost returns what is known of an address of host.
func (l *Locator) locateHost(host string, downloads func() (bool, string)) Located {
	known, ok := l.known(task{kind: taskHost, host: host})
	if !ok {
		return Located{Status: StatusPending}
	}
	if known.err != nil {
		return Located{Status: StatusFailed, Error: known.err.Error()}
	}
	addrs := known.value.addrs
	located := l.locate(addrs[max(0, slices.IndexFunc(addrs, Public))], downloads)
	for _, addr := range addrs {
		located.Resolved = append(located.Resolved, addr.String())
	}
	return located
}

// known returns what DNS answered to t, and otherwise has it asked.
func (l *Locator) known(t task) (kept[answer], bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if k, ok := l.cache[t]; ok && l.geo.now().Before(k.expires) {
		return k, true
	}
	l.ask(t)
	return kept[answer]{}, false
}

// ask has t looked up, unless it is pending or its line is full. Call it with mu held.
func (l *Locator) ask(t task) {
	line := &l.lines[t.kind]
	if l.closed || l.pending[t] || len(line.waiting) >= lineSize {
		return
	}
	l.pending[t] = true
	line.waiting = append(line.waiting, t)
	if line.busy < line.workers {
		line.busy++
		l.running.Go(func() { l.work(line) })
	}
}

// work looks up what waits in line until nothing does.
func (l *Locator) work(line *line) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for len(line.waiting) != 0 {
		t := line.waiting[0]
		line.waiting = line.waiting[1:]
		l.mu.Unlock()
		// IP location may have been turned off since it was asked.
		if l.geo.enabled() {
			l.look(t)
		}
		l.mu.Lock()
		delete(l.pending, t)
	}
	line.busy--
}

// look looks t up and caches the answer.
func (l *Locator) look(t task) {
	if t.kind == taskLocation {
		l.geo.learn(l.ctx, t.addr)
		return
	}
	ctx, cancel := context.WithTimeout(l.ctx, nameTimeout)
	defer cancel()
	var found answer
	var err error
	if t.kind == taskHost {
		found.addrs, err = l.options.Resolve(ctx, t.host)
		if len(found.addrs) == 0 && err == nil {
			err = errors.New("the name has no address")
		}
		found.addrs = slices.Clone(found.addrs[:min(len(found.addrs), maxNames)])
		for i, addr := range found.addrs {
			found.addrs[i] = addr.Unmap()
		}
	} else {
		var names []string
		names, err = l.queryAddr(ctx, t.addr)
		for _, name := range names {
			if name = normalizeHost(name); ValidHost(name) && !slices.Contains(found.names, name) && len(found.names) < maxNames {
				found.names = append(found.names, name)
			}
		}
	}
	ttl := nameTTL
	if err != nil {
		ttl = nameFailedTTL
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.geo.now()
	keep(l.cache, t, kept[answer]{found, err, now.Add(ttl)}, now)
}
