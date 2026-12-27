package entry

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/bored/internal/lib/listen"
	"github.com/wzshiming/bored/internal/lib/log"
)

// firstEventTimeout bounds how long Start waits for what it starts to report its first result.
const firstEventTimeout = 2 * time.Second

// updateTimeout bounds how long Settle waits for a running entry to take what changed.
const updateTimeout = 30 * time.Second

// Spec is an entry to run.
type Spec struct {
	// Name is that of the proxy or the forward, or tun or tproxy: no two entries of a Set share one.
	Name string
	Kind Kind
	// Listen is the configured address a proxy or a forward listens on, and Target the one target of a forward.
	Listen, Target string
	// Remote tells that a server listens for it rather than this machine.
	Remote bool
	// Fingerprint differs for an entry that changed so that it has to start anew.
	Fingerprint string
	// Update, unless nil, has the entry that runs with the same Fingerprint take what this Spec changes in place; ok is
	// false when it could not, whereupon it starts anew.
	Update func(ctx context.Context) (ok bool, err error)
	// Start builds what the entry runs, until ctx ends; run then serves it and tells r what becomes of it. The error of
	// either is a failure of the entry. That of the run of a proxy or a forward tells nothing, as it reports its own
	// failures and goes on. Start is called by Set.Start, and run on a goroutine of its own.
	Start func(ctx context.Context, r *Reporter) (run func() error, err error)
}

// Options configure a Set.
type Options struct {
	// Retries tells whether a capture that failed with err starts again by itself.
	Retries func(err error) bool
	// Retry has the entries settled and started again, by Settle and Start, for the capture called name alone: it
	// is called once the delay of its failure passed, on a goroutine of its own.
	Retry func(name string)
	// Delays are those of the retries, defaultDelays when they are zero.
	Delays Delays
}

// Delays are how long a capture that failed waits to start again: First after the first failure in a row, twice as long
// after each more, and Longest at most.
type Delays struct {
	First, Longest time.Duration
	// Stable is how long a capture runs for its failure to start the count of failures over.
	Stable time.Duration
}

// defaultDelays are the Delays of a Set that is given none.
var defaultDelays = Delays{First: time.Second, Longest: time.Minute, Stable: time.Minute}

// after is the delay after the attempt-th failure in a row.
func (d Delays) after(attempt int) time.Duration {
	delay := d.First
	for i := 1; i < attempt && delay < d.Longest; i++ {
		delay *= 2
	}
	return min(delay, d.Longest)
}

// Set runs entries by name. Settle and Start apply others, one call at a time, which the caller sees to; the rest is
// safe for concurrent use.
type Set struct {
	options Options
	// root ends with Stop, and with it all that runs.
	root   context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	// running are the entries that run by name, as start started them: the business of Settle and Start, as is leaving.
	running map[string]*running
	// leaving are the captures that go on until Start started those that take their place.
	leaving []*running

	// mu guards what follows.
	mu sync.Mutex
	// rules are the states of the entries, in their order.
	rules []*Rule
	// failures counts the failures in a row of each capture, and retries are the timers that start each again.
	failures map[string]int
	retries  map[string]*time.Timer

	// halted is set by Stop before it takes mu, so that a start or a failure counted under mu that comes after it sees it,
	// and leaves nothing running and no timer behind.
	halted atomic.Bool
}

// running is an entry that was started: its fingerprint tells whether another differs from it, cancel stops it and done
// is closed once it exited.
type running struct {
	fingerprint string
	// stale has it start anew though its fingerprint is the same: it could not take what changed.
	stale  bool
	state  *Rule
	cancel context.CancelFunc
	done   chan struct{}
}

// New returns a Set that runs nothing yet.
func New(options Options) *Set {
	if options.Delays == (Delays{}) {
		options.Delays = defaultDelays
	}
	root, cancel := context.WithCancel(context.Background())
	return &Set{
		options: options, root: root, cancel: cancel,
		running: map[string]*running{}, failures: map[string]int{}, retries: map[string]*time.Timer{},
	}
}

// Rules are the states of the entries, copied, in their order.
func (s *Set) Rules() []Rule {
	s.mu.Lock()
	defer s.mu.Unlock()
	rules := make([]Rule, 0, len(s.rules))
	for _, rule := range s.rules {
		rules = append(rules, *rule)
	}
	return rules
}

// Stop stops the entries for good; nothing starts them again.
func (s *Set) Stop() {
	s.halted.Store(true)
	s.mu.Lock()
	for _, retry := range s.retries {
		retry.Stop()
	}
	s.mu.Unlock()
	s.cancel()
}

// Wait waits for the entries Stop stopped to exit.
func (s *Set) Wait() { s.wg.Wait() }

// Settle has the entries that keep running take what specs change in place, and stops every entry that is not among
// specs, changed or is neither running nor opening, see isOpening, and waits for it to exit: Start starts those of specs
// again. retried, unless empty, is the capture they are settled again for, the one entry to start again though nothing of
// it changed.
//
// A capture that gives way to another goes on until that one is up or failed, see Start, for no traffic to pass by both.
func (s *Set) Settle(specs []Spec, retried string) {
	fingerprints := make(map[string]string, len(specs))
	for _, spec := range specs {
		fingerprints[spec.Name] = spec.Fingerprint
		if spec.Update != nil {
			s.update(spec, retried)
		}
	}
	s.stopStale(specs, fingerprints, retried)
}

// update has the entry of spec take what it changes when it keeps running. When it cannot, it is marked to restart,
// which opens it again: a failed update thus leaves the entry as starting it by spec would. One that is not up is
// marked as well, but for a proxy or a forward that is opening, and for one that failed or is opening while the entries are
// settled again for retried, another: it may come up, with what it took before, by the time stopStale looks. A proxy or a
// forward takes it then all the same.
func (s *Set) update(spec Spec, retried string) {
	r, ok := s.running[spec.Name]
	if !ok || spec.Fingerprint != r.fingerprint {
		return
	}
	if !s.isOpening(r) && !s.isRunning(r) {
		if retried == "" || spec.Name == retried {
			r.stale = true
			return
		}
		if spec.Kind.Captures() {
			return
		}
	}
	ctx, cancel := context.WithTimeout(s.root, updateTimeout)
	defer cancel()
	applied, err := spec.Update(ctx)
	switch {
	case applied:
		return
	case err != nil:
		log.Warn("Update failed, reopening", "rule", spec.Name, "err", err)
	default:
		log.Info("Reopening", "rule", spec.Name)
	}
	r.stale = true
}

func (s *Set) isRunning(r *running) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return r.state.Running
}

// isOpening tells whether r, a proxy or a forward, has neither listened nor failed yet, as while the server that is to
// listen for it takes its time.
func (s *Set) isOpening(r *running) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !r.state.Kind.Captures() && !r.state.Running && r.state.Err == nil
}

// stopStale stops every entry that vanished, changed or is neither running nor opening, and waits for it to exit. With
// retried, only the entry of that name is started again for not running. A capture that vanished as another of specs is to
// start is left to Start.
func (s *Set) stopStale(specs []Spec, fingerprints map[string]string, retried string) {
	var stopped, vanished []*running
	for name, r := range s.running {
		// Opening first: it may come up in between.
		opening := s.isOpening(r)
		up := s.isRunning(r)
		if fingerprint, ok := fingerprints[name]; ok && fingerprint == r.fingerprint && !r.stale && (up || opening || retried != "" && name != retried) {
			continue
		}
		delete(s.running, name)
		if _, ok := fingerprints[name]; !ok && up && r.state.Kind.Captures() {
			vanished = append(vanished, r)
			continue
		}
		stopped = append(stopped, r)
	}
	if slices.ContainsFunc(specs, func(spec Spec) bool { return spec.Kind.Captures() && s.running[spec.Name] == nil }) {
		s.leaving = vanished
	} else {
		stopped = append(stopped, vanished...)
	}
	stop(stopped)
}

// stop stops the entries of stopped, and waits for them to exit.
func stop(stopped []*running) {
	for _, r := range stopped {
		r.cancel()
	}
	for _, r := range stopped {
		<-r.done
	}
}

// Start starts every entry of specs, which Settle settled, that does not run yet, and tells the states of specs from then
// on. It returns the first error each of those it started reports within firstEventTimeout, after its name, joined; those
// that failed go on trying. The captures Settle left running stop once those that take their place are up or failed.
func (s *Set) Start(specs []Spec) error {
	rules := s.syncRules(specs)
	timer := time.NewTimer(firstEventTimeout)
	defer timer.Stop()
	firsts := make([]<-chan error, len(specs))
	for i, spec := range specs {
		if _, ok := s.running[spec.Name]; !ok {
			firsts[i] = s.start(spec, rules[i])
		}
	}
	var started []<-chan error
	if len(s.leaving) != 0 {
		// Those that give way go on for as long as the others take to open.
		started = make([]<-chan error, len(specs))
		for i, spec := range specs {
			if spec.Kind.Captures() {
				started[i], firsts[i] = firsts[i], nil
			}
		}
	}
	failures := collectFirstErrors(specs, firsts, timer.C)
	if started != nil {
		opening, cancel := context.WithTimeout(s.root, updateTimeout)
		failures = append(failures, collectFirstErrors(specs, started, opening.Done())...)
		cancel()
	}
	stop(s.leaving)
	s.leaving = nil
	return errors.Join(failures...)
}

// syncRules publishes the state of every entry of specs, that of those that kept running as it is but for its target.
func (s *Set) syncRules(specs []Spec) []*Rule {
	rules := make([]*Rule, 0, len(specs))
	for _, spec := range specs {
		if r, ok := s.running[spec.Name]; ok {
			rules = append(rules, r.state)
			continue
		}
		rules = append(rules, &Rule{Name: spec.Name, Kind: spec.Kind, Address: spec.Listen, Target: spec.Target, Remote: spec.Remote})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, spec := range specs {
		rules[i].Target = spec.Target
	}
	s.rules = rules
	return rules
}

// start starts the entry of spec, whose state is state, and serves it until s stops or it is stopped. The returned
// channel yields its first result, that it listens or captures or why not; the error of Spec.Start is delivered there too.
func (s *Set) start(spec Spec, state *Rule) <-chan error {
	ctx, cancel := context.WithCancel(s.root)
	r := &running{fingerprint: spec.Fingerprint, state: state, cancel: cancel, done: make(chan struct{})}
	s.running[spec.Name] = r
	report := &Reporter{set: s, ctx: ctx, state: state, first: make(chan error, 1)}
	run, err := spec.Start(ctx, report)
	if err != nil {
		report.Report(listen.Event{Err: err})
		cancel()
		close(r.done)
		return report.first
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.halted.Load() {
		cancel()
		close(r.done)
		return nil
	}
	s.wg.Go(func() {
		defer close(r.done)
		started := time.Now()
		err := run()
		if spec.Kind.Captures() {
			s.captureEnded(ctx, report, err, time.Since(started))
		}
	})
	return report.first
}

// captureEnded tells that the capture of report ended with err after it ran for ran, and has one that failed start again.
func (s *Set) captureEnded(ctx context.Context, report *Reporter, err error, ran time.Duration) {
	report.down()
	if ctx.Err() != nil {
		return
	}
	attempt, delay := s.retryAfter(report.state.Name, err, ran)
	report.Report(listen.Event{Err: err, Attempt: attempt, Backoff: delay})
}

// retryAfter counts the failure, with err after it ran for ran, of the capture called name and, unless it does not
// retry, has Options.Retry called after the delay of its attempt: that starts the capture alone, as what is configured by
// then has it. It returns the attempt, 0 when the capture does not retry, and the delay.
func (s *Set) retryAfter(name string, err error, ran time.Duration) (int, time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.halted.Load() {
		return 0, 0
	}
	if !s.options.Retries(err) {
		delete(s.failures, name)
		return 0, 0
	}
	if ran >= s.options.Delays.Stable {
		s.failures[name] = 0
	}
	s.failures[name]++
	attempt := s.failures[name]
	delay := s.options.Delays.after(attempt)
	if retry := s.retries[name]; retry != nil {
		retry.Stop()
	}
	s.retries[name] = time.AfterFunc(delay, func() { s.options.Retry(name) })
	return attempt, delay
}

// collectFirstErrors waits for the first result of each entry started until deadline fires,
// after which only results already delivered are taken.
func collectFirstErrors[T any](specs []Spec, firsts []<-chan error, deadline <-chan T) []error {
	var failures []error
	timedOut := false
	for index, first := range firsts {
		if first == nil {
			continue
		}
		var firstErr error
		if !timedOut {
			select {
			case firstErr = <-first:
			case <-deadline:
				timedOut = true
			}
		}
		if timedOut {
			select {
			case firstErr = <-first:
			default:
			}
		}
		if firstErr != nil {
			failures = append(failures, fmt.Errorf("%s: %w", specs[index].Name, firstErr))
		}
	}
	return failures
}

// Reporter is told what becomes of an entry that was started.
type Reporter struct {
	set *Set
	// ctx is that of the entry, and state its state, which the mu of set guards.
	ctx   context.Context
	state *Rule
	// first takes the first result of the entry.
	first chan error
}

// Report records event, that a proxy or a forward listens or why it does not, on the state of the entry, and logs it.
func (r *Reporter) Report(event listen.Event) {
	if r.ctx.Err() != nil && listen.IsClosedConnError(event.Err) {
		return
	}
	state := r.state
	r.set.mu.Lock()
	if event.Addr != nil {
		state.Address = event.Addr.String()
		if !state.Remote {
			state.Address = dialableAddress(state.Address)
		}
		state.Running, state.Attempt, state.Err = true, 0, nil
	} else {
		state.Running, state.Attempt, state.Err = false, event.Attempt, event.Err
	}
	address, target := state.Address, state.Target
	r.set.mu.Unlock()
	switch {
	case event.Addr == nil && state.Kind.Captures():
		logFailure(event.Err, "Capture", event.Attempt, event.Backoff, "rule", state.Name)
	case event.Addr == nil:
		logFailure(event.Err, "Listen "+address, event.Attempt, event.Backoff, "rule", state.Name)
	case target == "":
		log.Info("Listen "+address, "rule", state.Name)
	default:
		log.Info("Listen "+address, "rule", state.Name, "target", target)
	}
	r.deliver(event.Err)
}

// Up records that a capture came up on on, the interface of the TUN or the packet filter of the TPROXY capture. It is down
// again once its run returns.
func (r *Reporter) Up(on string) {
	r.capturing(true, on)
	r.deliver(nil)
}

func (r *Reporter) down() { r.capturing(false, "") }

func (r *Reporter) capturing(up bool, on string) {
	r.set.mu.Lock()
	defer r.set.mu.Unlock()
	if r.state.Kind == KindTUN {
		r.state.Tun = on
	} else {
		r.state.TProxy = on
	}
	if r.state.Running = up; up {
		r.state.Attempt, r.state.Err = 0, nil
	}
}

// deliver delivers err, or that there is none, as the first result unless one was before.
func (r *Reporter) deliver(err error) {
	select {
	case r.first <- err:
	default:
	}
}

// logFailure logs the attempt-th failure in a row to do what, by whom keysAndValues name. Only the
// first failure of an outage alerts; retries stay in the log as warnings.
func logFailure(err error, what string, attempt int, backoff time.Duration, keysAndValues ...any) {
	if attempt <= 1 {
		log.Error(err, what, slices.Concat(keysAndValues, []any{"attempt", attempt, "backoff", backoff})...)
		return
	}
	log.Warn(what, slices.Concat([]any{"err", err}, keysAndValues, []any{"attempt", attempt, "backoff", backoff})...)
}
