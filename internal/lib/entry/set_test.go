package entry

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/lib/listen"
	"github.com/wzshiming/bored/internal/lib/log"
	"github.com/wzshiming/bored/internal/lib/testutil"
)

const wait = 5 * time.Second

// errDenied is the error a capture of these tests does not start again after.
var errDenied = errors.New("denied")

// testSet is a Set with what a program around it does: it keeps the specs, and applies them again for a retry.
type testSet struct {
	*Set
	mu      sync.Mutex
	specs   []Spec
	retried []string
}

func newTestSet(t *testing.T, delays Delays) *testSet {
	s := &testSet{}
	s.Set = New(Options{
		Retries: func(err error) bool { return !errors.Is(err, errDenied) },
		Retry: func(name string) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.retried = append(s.retried, name)
			s.Settle(s.specs, name)
			_ = s.Start(s.specs)
		},
		Delays: delays,
	})
	t.Cleanup(func() { s.Stop(); s.Wait() })
	return s
}

// fast are delays of milliseconds.
var fast = Delays{First: 10 * time.Millisecond, Longest: 40 * time.Millisecond, Stable: time.Minute}

func (s *testSet) apply(specs ...Spec) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.specs = specs
	s.Settle(specs, "")
	return s.Start(specs)
}

// rule is the state of the entry called name, zero for none.
func (s *testSet) rule(name string) Rule {
	for _, rule := range s.Rules() {
		if rule.Name == name {
			return rule
		}
	}
	return Rule{}
}

func (s *testSet) until(t *testing.T, name string, ok func(Rule) bool) Rule {
	t.Helper()
	var last Rule
	testutil.Eventually(t, wait, "the state of "+name, func() bool {
		last = s.rule(name)
		return ok(last)
	})
	return last
}

func isUp(r Rule) bool { return r.Running }

// proxy is a proxy that listens on address of this machine and closes what it accepts; starts counts its starts.
func proxy(name, address string, starts *atomic.Int32) Spec {
	return listening(name, address, starts, func(ctx context.Context) (net.Listener, error) {
		return (&net.ListenConfig{}).Listen(ctx, "tcp", address)
	})
}

func listening(name, address string, starts *atomic.Int32, open func(context.Context) (net.Listener, error)) Spec {
	return Spec{Name: name, Kind: KindProxy, Listen: address, Fingerprint: address, Start: func(ctx context.Context, r *Reporter) (func() error, error) {
		if starts != nil {
			starts.Add(1)
		}
		return func() error {
			return listen.Serve(ctx, open, func(_ context.Context, listener net.Listener) error {
				for {
					conn, err := listener.Accept()
					if err != nil {
						return err
					}
					conn.Close()
				}
			}, r.Report)
		}, nil
	}}
}

// capture is a capture on on, which fails with each error sent to failures, or as it opens with those of opens in turn.
type capture struct {
	starts   atomic.Int32
	opens    []error
	failures chan error
	updates  func(ctx context.Context) (bool, error)
}

func (c *capture) spec(name string, kind Kind, on string) Spec {
	return Spec{Name: name, Kind: kind, Fingerprint: "same", Update: func(ctx context.Context) (bool, error) {
		if c.updates == nil {
			return true, nil
		}
		return c.updates(ctx)
	}, Start: func(ctx context.Context, r *Reporter) (func() error, error) {
		start := int(c.starts.Add(1))
		return func() error {
			if start <= len(c.opens) {
				return c.opens[start-1]
			}
			r.Up(on)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case err := <-c.failures:
				return err
			}
		}, nil
	}}
}

func TestDelays(t *testing.T) {
	delays := Delays{First: time.Second, Longest: time.Minute}
	for attempt, want := range []time.Duration{time.Second, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second} {
		if got := delays.after(attempt); got != want {
			t.Errorf("after(%d) = %v, want %v", attempt, got, want)
		}
	}
	if got := delays.after(1000); got != time.Minute {
		t.Errorf("after(1000) = %v, want a minute", got)
	}
}

func TestRetryAfterCountsFailuresInARow(t *testing.T) {
	s := newTestSet(t, fast)
	failed := errors.New("open failed")
	for want := 1; want <= 3; want++ {
		if attempt, delay := s.retryAfter("tun", failed, time.Millisecond); attempt != want || delay != fast.after(want) {
			t.Fatalf("attempt %d, delay %v; want attempt %d", attempt, delay, want)
		}
	}
	if attempt, _ := s.retryAfter("tun", failed, fast.Stable); attempt != 1 {
		t.Fatalf("attempt after a capture that ran long = %d, want 1", attempt)
	}
	if attempt, delay := s.retryAfter("tun", errDenied, time.Millisecond); attempt != 0 || delay != 0 {
		t.Fatalf("attempt %d, delay %v; want no retry", attempt, delay)
	}
	if attempt, _ := s.retryAfter("tun", failed, time.Millisecond); attempt != 1 {
		t.Fatalf("attempt after a capture that does not retry = %d, want the count started over", attempt)
	}
	s.Stop()
	if attempt, delay := s.retryAfter("tun", failed, time.Millisecond); attempt != 0 || delay != 0 {
		t.Fatalf("attempt %d, delay %v once stopped; want no retry", attempt, delay)
	}
}

// Rules are copies: what holds them sees no change.
func TestRulesCopiesTheState(t *testing.T) {
	s := newTestSet(t, fast)
	c := &capture{}
	if err := s.apply(proxy("alpha", "127.0.0.1:0", nil), c.spec("tun", KindTUN, "utun9")); err != nil {
		t.Fatal(err)
	}
	before := s.Rules()
	if len(before) != 2 || !before[0].Running || before[0].Address == "127.0.0.1:0" || before[1].Tun != "utun9" || before[1].TProxy != "" {
		t.Fatalf("rules = %+v", before)
	}
	if err := s.apply(proxy("alpha", "127.0.0.1:0", nil)); err != nil {
		t.Fatal(err)
	}
	if after := s.Rules(); len(after) != 1 || after[0] != before[0] {
		t.Fatalf("rules = %+v, want alpha as it was in %+v", after, before)
	}
	if !before[1].Running {
		t.Fatal("the rules held changed as the capture stopped")
	}
}

// What did not change keeps running; what did, or is gone, stops before what takes its address starts.
func TestStartRunsWhatChangedAlone(t *testing.T) {
	s := newTestSet(t, fast)
	var kept, moved atomic.Int32
	free, _ := net.Listen("tcp", "127.0.0.1:0")
	address := free.Addr().String()
	free.Close()
	if err := s.apply(proxy("kept", "127.0.0.1:0", &kept), proxy("first", address, &moved)); err != nil {
		t.Fatal(err)
	}
	before := s.rule("kept")
	if err := s.apply(proxy("second", address, &moved), proxy("kept", "127.0.0.1:0", &kept)); err != nil {
		t.Fatal(err)
	}
	if rules := s.Rules(); len(rules) != 2 || rules[0].Name != "second" || !rules[0].Running || rules[0].Address != address || rules[1] != before {
		t.Fatalf("rules = %+v, want second at %s, and %+v", rules, address, before)
	}
	if kept.Load() != 1 || moved.Load() != 2 {
		t.Fatalf("%d starts of what did not change, %d of what did", kept.Load(), moved.Load())
	}
}

func TestBindFailuresRetryIndependently(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	s := newTestSet(t, fast)
	started := time.Now()
	err = s.apply(proxy("occupied", occupied.Addr().String(), nil), proxy("running", "127.0.0.1:0", nil))
	if err == nil || !strings.HasPrefix(err.Error(), "occupied: ") {
		t.Fatalf("Start = %v", err)
	}
	if elapsed := time.Since(started); elapsed >= time.Second {
		t.Fatalf("local failure took %s", elapsed)
	}
	if failed := s.rule("occupied"); failed.Running || failed.Attempt < 1 || failed.Err == nil || !s.rule("running").Running {
		t.Fatalf("rules = %+v", s.Rules())
	}
	s.until(t, "occupied", func(r Rule) bool { return r.Attempt >= 2 })
	occupied.Close()
	if r := s.until(t, "occupied", isUp); r.Attempt != 0 || r.Err != nil || r.Address != occupied.Addr().String() {
		t.Fatalf("retry did not recover: %+v", r)
	}
}

// What is not running is started again though it did not change.
func TestStartRestartsWhatIsNotRunning(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	s := newTestSet(t, fast)
	var failed, up atomic.Int32
	specs := []Spec{proxy("occupied", occupied.Addr().String(), &failed), proxy("running", "127.0.0.1:0", &up)}
	if err := s.apply(specs...); err == nil {
		t.Fatal("an occupied port was bound")
	}
	if s.rule("occupied").Running {
		t.Fatalf("rules = %+v", s.Rules())
	}
	occupied.Close()
	// Its own retry may have come first, which leaves nothing to start.
	if err := s.apply(specs...); err != nil {
		t.Fatal(err)
	}
	if r := s.rule("occupied"); !r.Running || r.Err != nil || failed.Load() > 2 || up.Load() != 1 {
		t.Fatalf("rule = %+v after %d starts, %d of the one that ran", r, failed.Load(), up.Load())
	}
}

// What still opens, as by a server that does not answer, goes on when it did not change, and is not waited for again.
func TestStartKeepsWhatIsOpening(t *testing.T) {
	s := newTestSet(t, fast)
	var starts, updates, others atomic.Int32
	answer := make(chan struct{})
	slow := listening("slow", "127.0.0.1:0", &starts, func(ctx context.Context) (net.Listener, error) {
		select {
		case <-answer:
			return net.Listen("tcp", "127.0.0.1:0")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	takes := true
	slow.Update = func(context.Context) (bool, error) {
		updates.Add(1)
		return takes, nil
	}
	if err := s.apply(slow); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if err := s.apply(slow, proxy("other", "127.0.0.1:0", &others)); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(started); took >= firstEventTimeout {
		t.Errorf("applying another took %s", took)
	}
	if starts.Load() != 1 || updates.Load() != 1 || !s.rule("other").Running {
		t.Errorf("%d starts and %d updates, rules = %+v", starts.Load(), updates.Load(), s.Rules())
	}
	// It starts anew for what it cannot take, and once it changed.
	takes = false
	if err := s.apply(slow); err != nil || starts.Load() != 2 {
		t.Errorf("%d starts, %v", starts.Load(), err)
	}
	takes, slow.Fingerprint = true, "another"
	if err := s.apply(slow); err != nil || starts.Load() != 3 {
		t.Errorf("%d starts, %v", starts.Load(), err)
	}
	close(answer)
	s.until(t, "slow", isUp)
}

// lines is an output of the log.
type lines struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (l *lines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

// of are the lines of the rule called name at level.
func (l *lines) of(name, level string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var found []string
	for line := range strings.Lines(l.text.String()) {
		if strings.Contains(line, " rule="+name) && strings.Contains(line, " level="+level+" ") {
			found = append(found, line)
		}
	}
	return found
}

// An outage alerts once: its first failure is an error, those of its retries are warnings.
func TestABindFailureAlertsOnce(t *testing.T) {
	out := &lines{}
	log.SetHandler(slog.NewTextHandler(out, nil))
	t.Cleanup(func() { log.SetHandler(nil) })
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	s := newTestSet(t, fast)
	if err := s.apply(proxy("occupied", occupied.Addr().String(), nil)); err == nil {
		t.Fatal("an occupied port was bound")
	}
	s.until(t, "occupied", func(r Rule) bool { return r.Attempt >= 3 })
	occupied.Close()
	s.until(t, "occupied", isUp)
	testutil.Eventually(t, wait, "the line of the address", func() bool { return len(out.of("occupied", "INFO")) != 0 })
	errorLines, warnLines, infoLines := out.of("occupied", "ERROR"), out.of("occupied", "WARN"), out.of("occupied", "INFO")
	if len(errorLines) != 1 || len(warnLines) < 2 || len(infoLines) != 1 {
		t.Fatalf("logged %d ERROR, %d WARN and %d INFO lines, want 1 ERROR, >= 2 WARN and 1 INFO", len(errorLines), len(warnLines), len(infoLines))
	}
	first := errorLines[0]
	start, end := strings.Index(first, " msg="), strings.Index(first, " err=")
	if start < 0 || end < start || !strings.Contains(first, " attempt=1 ") {
		t.Fatalf("first failure = %q, want msg, err and attempt=1", first)
	}
	msg := first[start:end]
	for _, line := range warnLines {
		if !strings.Contains(line, msg) || !strings.Contains(line, " err=") || !strings.Contains(line, " attempt=") ||
			strings.Contains(line, " attempt=1 ") || !strings.Contains(line, " backoff=") {
			t.Fatalf("retry = %q, want%s with err, attempt >= 2 and backoff", line, msg)
		}
	}
	if strings.Contains(infoLines[0], " attempt=") {
		t.Fatalf("recovery = %q, want a bound address", infoLines[0])
	}
}

// dropped is a listener that fails at once.
type dropped struct{}

func (dropped) Accept() (net.Conn, error) { return nil, errors.New("listener dropped") }
func (dropped) Close() error              { return nil }
func (dropped) Addr() net.Addr            { return &net.TCPAddr{IP: net.IPv4zero, Port: 12345} }

// Those that hang share one deadline, and the first result of each is the one told, whatever follows it.
func TestStartSharesTheDeadlineAndTellsTheFirstResult(t *testing.T) {
	hang := func(ctx context.Context) (net.Listener, error) { <-ctx.Done(); return nil, ctx.Err() }
	var drops atomic.Int32
	drop := func(ctx context.Context) (net.Listener, error) {
		if drops.Add(1) == 1 {
			return dropped{}, nil
		}
		return hang(ctx)
	}
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	s := newTestSet(t, fast)
	specs := []Spec{
		listening("hung-one", "0.0.0.0:0", nil, hang), listening("hung-two", "0.0.0.0:0", nil, hang),
		proxy("occupied", occupied.Addr().String(), nil),
		listening("reset", "0.0.0.0:0", nil, drop), proxy("running", "127.0.0.1:0", nil),
	}
	for _, i := range []int{0, 1, 3} {
		specs[i].Remote = true
	}
	started := time.Now()
	err = s.apply(specs...)
	if elapsed := time.Since(started); elapsed < 1900*time.Millisecond || elapsed > 2500*time.Millisecond {
		t.Fatalf("shared deadline took %s", elapsed)
	}
	if err == nil || !strings.HasPrefix(err.Error(), "occupied: ") || strings.Contains(err.Error(), "reset: ") || strings.Contains(err.Error(), "hung-") {
		t.Fatalf("first errors = %v", err)
	}
	rules := s.Rules()
	for _, rule := range rules[:2] {
		if rule.Running || rule.Attempt != 0 || rule.Err != nil || !rule.Remote {
			t.Fatalf("unresolved entry: %+v", rule)
		}
	}
	if rules[3].Running || rules[3].Attempt != 1 || rules[3].Err == nil || rules[3].Address != "0.0.0.0:12345" || !rules[4].Running {
		t.Fatalf("later events not reflected: %+v", rules)
	}
	started = time.Now()
	if err := s.apply(); err != nil || time.Since(started) >= time.Second {
		t.Fatalf("canceling pending listens did not finish promptly: %v", err)
	}
}

// What cannot be built tells why, and is left for the next Start.
func TestStartTellsWhatCannotBeBuilt(t *testing.T) {
	s := newTestSet(t, fast)
	failure := errors.New("no such hop")
	broken := Spec{Name: "broken", Kind: KindForward, Target: "192.0.2.1:80", Start: func(context.Context, *Reporter) (func() error, error) { return nil, failure }}
	if err := s.apply(broken); !errors.Is(err, failure) || err.Error() != "broken: no such hop" {
		t.Fatalf("Start = %v", err)
	}
	if r := s.rule("broken"); r.Running || r.Attempt != 0 || !errors.Is(r.Err, failure) || r.Target != "192.0.2.1:80" {
		t.Fatalf("rule = %+v", r)
	}
}

// A capture that fails to open, or that dies, starts again by itself, and the others keep running.
func TestACaptureThatFailsStartsAgain(t *testing.T) {
	s := newTestSet(t, fast)
	var others atomic.Int32
	notYet := errors.New("no route yet")
	// The second is denied, which trying again would only ask for once more.
	failing := &capture{opens: []error{notYet, notYet, notYet, notYet}, failures: make(chan error)}
	denied := &capture{opens: []error{errDenied, errDenied}}
	specs := []Spec{proxy("alpha", "127.0.0.1:0", &others), denied.spec("tproxy", KindTPROXY, "nftables"), failing.spec("tun", KindTUN, "utun9")}
	if err := s.apply(specs...); !errors.Is(err, errDenied) || !errors.Is(err, notYet) {
		t.Fatalf("Start = %v, want both failures", err)
	}
	up := s.until(t, "tun", isUp)
	if up.Tun != "utun9" || up.Attempt != 0 || up.Err != nil {
		t.Fatalf("rule once up = %+v", up)
	}
	if starts := failing.starts.Load(); starts != 5 {
		t.Fatalf("starts = %d, want 5: four that failed and the one that worked", starts)
	}
	failing.failures <- errors.New("device gone")
	testutil.Eventually(t, wait, "the capture to open again", func() bool { return failing.starts.Load() == 6 && isUp(s.rule("tun")) })
	if r := s.rule("tproxy"); denied.starts.Load() != 1 || r.Running || r.Attempt != 0 || !errors.Is(r.Err, errDenied) {
		t.Fatalf("the capture that was denied = %+v after %d starts, want it left so", r, denied.starts.Load())
	}
	if others.Load() != 1 || !s.rule("alpha").Running {
		t.Fatalf("the proxy was started %d times: %+v", others.Load(), s.rule("alpha"))
	}
}

// Settling the entries for the caller tries the capture that was denied again.
func TestACaptureDeniedIsTriedAsItIsAppliedAgain(t *testing.T) {
	s := newTestSet(t, fast)
	denied := &capture{opens: []error{errDenied}}
	if err := s.apply(denied.spec("tproxy", KindTPROXY, "nftables")); !errors.Is(err, errDenied) {
		t.Fatalf("Start = %v", err)
	}
	if err := s.apply(denied.spec("tproxy", KindTPROXY, "nftables")); err != nil {
		t.Fatal(err)
	}
	if r := s.rule("tproxy"); !r.Running || r.TProxy != "nftables" || denied.starts.Load() != 2 {
		t.Fatalf("rule = %+v after %d starts", r, denied.starts.Load())
	}
}

// Each capture starts again after its own delay: the first failure of one is not kept waiting by the many of another.
func TestCapturesRetryEachAfterItsOwnDelay(t *testing.T) {
	s := newTestSet(t, Delays{First: 100 * time.Millisecond, Longest: time.Hour, Stable: time.Minute})
	failing := &capture{opens: []error{errors.New("no route yet")}}
	if err := s.apply(failing.spec("tun", KindTUN, "utun9")); err == nil {
		t.Fatal("the first start did not fail")
	}
	// TPROXY failed for the twentieth time: it is next due in an hour.
	s.Set.mu.Lock()
	s.failures["tproxy"] = 19
	s.Set.mu.Unlock()
	if attempt, delay := s.retryAfter("tproxy", errors.New("failed"), time.Millisecond); attempt != 20 || delay != time.Hour {
		t.Fatalf("attempt %d, delay %v; want attempt 20 after an hour", attempt, delay)
	}
	s.until(t, "tun", isUp)
}

// A capture takes what it can change in place, and starts anew when it cannot or its fingerprint changed.
func TestSettleUpdatesACaptureInPlace(t *testing.T) {
	s := newTestSet(t, fast)
	var updates int
	taken, failure := true, error(nil)
	c := &capture{updates: func(context.Context) (bool, error) { updates++; return taken, failure }}
	spec := c.spec("tun", KindTUN, "utun9")
	for _, step := range []struct {
		name            string
		change          func()
		updates, starts int
	}{
		{"started", func() {}, 0, 1},
		{"updated", func() {}, 1, 1},
		{"not up yet", func() { taken = false }, 2, 2},
		{"failed", func() { failure = errors.New("no route") }, 3, 3},
		{"changed", func() { spec.Fingerprint, taken, failure = "other", true, nil }, 3, 4},
	} {
		step.change()
		if err := s.apply(spec); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if starts := int(c.starts.Load()); updates != step.updates || starts != step.starts || !s.rule("tun").Running {
			t.Fatalf("%s: %d updates, %d starts, %+v; want %d and %d", step.name, updates, starts, s.rule("tun"), step.updates, step.starts)
		}
	}
}

// Stop ends what runs for good, a retry that is due included.
func TestStopStopsForGood(t *testing.T) {
	s := newTestSet(t, Delays{First: 50 * time.Millisecond, Longest: time.Second, Stable: time.Minute})
	failing := &capture{opens: []error{errors.New("no route yet")}}
	_ = s.apply(failing.spec("tun", KindTUN, "utun9"), proxy("alpha", "127.0.0.1:0", nil))
	address := s.rule("alpha").Address
	s.Stop()
	s.Wait()
	time.Sleep(100 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.retried) != 0 || failing.starts.Load() != 1 {
		t.Fatalf("retried %q, %d starts after Stop", s.retried, failing.starts.Load())
	}
	if conn, err := net.Dial("tcp", address); err == nil {
		conn.Close()
		t.Fatal("the proxy still listens")
	}
	if err := s.Start([]Spec{proxy("late", address, nil)}); err != nil {
		t.Fatal(err)
	}
	s.Wait()
	if s.rule("late").Running {
		t.Fatal("a proxy started once stopped for good")
	}
}

// A capture that gives way to another stops only once that one is up, or failed to come up.
func TestACaptureGivesWayOnceAnotherIsUp(t *testing.T) {
	for _, scenario := range []struct {
		failure error
		opening time.Duration
	}{{nil, 20 * time.Millisecond}, {errDenied, 20 * time.Millisecond}, {nil, firstEventTimeout + 200*time.Millisecond}} {
		failure := scenario.failure
		s := newTestSet(t, fast)
		first := &capture{}
		if err := s.apply(first.spec("tun", KindTUN, "utun9")); err != nil {
			t.Fatal(err)
		}
		s.Set.mu.Lock()
		before := s.running["tun"]
		s.Set.mu.Unlock()
		next := (&capture{}).spec("tproxy", KindTPROXY, "nftables")
		start := next.Start
		var alongside bool
		next.Start = func(ctx context.Context, r *Reporter) (func() error, error) {
			run, err := start(ctx, r)
			return func() error {
				select {
				case <-before.done:
				case <-time.After(scenario.opening):
					alongside = true
				}
				if failure != nil {
					return failure
				}
				return run()
			}, err
		}
		if err := s.apply(next); !errors.Is(err, failure) {
			t.Fatalf("Start = %v, want %v", err, failure)
		}
		if !alongside {
			t.Fatal("the capture of before stopped before the next was up")
		}
		select {
		case <-before.done:
		default:
			t.Fatal("the capture of before goes on")
		}
		if rules := s.Rules(); len(rules) != 1 || rules[0].Running != (failure == nil) {
			t.Fatalf("states = %+v, want that of the next alone", rules)
		}
	}
}
