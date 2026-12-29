package download

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/lib/value"
)

// server serves body with the validators of its version, those of them it is set to, and answers 304 to a request that
// bears them.
type server struct {
	*httptest.Server
	etag, lastModified bool

	mu        sync.Mutex
	body      string
	version   int
	full, not int
}

func newServer(t *testing.T, body string) *server {
	s := &server{body: body, etag: true}
	s.Server = httptest.NewServer(s)
	t.Cleanup(s.Close)
	return s
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.body == "" {
		http.Error(w, "gone", http.StatusNotFound)
		return
	}
	etag := fmt.Sprintf(`"v%d"`, s.version)
	modified := time.Date(2026, 1, 1, 0, 0, s.version, 0, time.UTC).Format(http.TimeFormat)
	if s.etag {
		w.Header().Set("ETag", etag)
	}
	if s.lastModified {
		w.Header().Set("Last-Modified", modified)
	}
	if s.etag && r.Header.Get("If-None-Match") == etag || !s.etag && s.lastModified && r.Header.Get("If-Modified-Since") == modified {
		s.not++
		w.WriteHeader(http.StatusNotModified)
		return
	}
	s.full++
	_, _ = io.WriteString(w, s.body)
}

func (s *server) set(body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.body = body
	s.version++
}

func (s *server) counts() (full, not int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.full, s.not
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// refusesHTML is the check of the targets of these tests.
func refusesHTML(content []byte) error {
	if strings.HasPrefix(string(content), "<") {
		return errors.New("holds no entry")
	}
	return nil
}

// target is url kept in dir, downloaded every day.
func target(dir, url string) value.Target {
	return value.Target{URL: url, File: value.CacheFile(dir, url), Interval: 24 * time.Hour, MaxSize: 1 << 20, Timeout: time.Minute, Check: refusesHTML}
}

// listing is the plan of the group l of targets.
func listing(targets ...value.Target) Plan {
	return Plan{Groups: map[string][]value.Target{"l": targets}}
}

func content(p Plan) string {
	content, _ := os.ReadFile(p.Groups["l"][0].File)
	return string(content)
}

// newManager returns a Manager that counts the changes it tells.
func newManager(t *testing.T) (*Manager, *atomic.Int32) {
	var changes atomic.Int32
	m := New(Options{Changed: func(done func()) { changes.Add(1); done() }})
	t.Cleanup(m.Close)
	return m, &changes
}

// makeDue has m download the plan p again now, as once its interval passed: what is kept beside the file tells that it was
// downloaded long ago, and a Configure without the plan and one with it read that. No download may be under way.
func makeDue(t *testing.T, m *Manager, p Plan) {
	t.Helper()
	m.Configure(Plan{})
	file := p.Groups["l"][0].File
	kept := readMeta(file)
	kept.Checked = time.Now().Add(-2 * 24 * time.Hour)
	if err := writeMeta(file, kept); err != nil {
		t.Fatal(err)
	}
	m.Configure(p)
}

func TestManagerDownloadsKeepsAndRefreshes(t *testing.T) {
	for _, test := range []struct{ etag, lastModified bool }{{true, false}, {false, true}, {true, true}, {false, false}} {
		t.Run(fmt.Sprintf("etag=%v,last-modified=%v", test.etag, test.lastModified), func(t *testing.T) {
			s := newServer(t, "first.example\n")
			s.etag, s.lastModified = test.etag, test.lastModified
			dir := filepath.Join(t.TempDir(), "cache")
			plan := listing(target(dir, s.URL))
			m, changes := newManager(t)
			m.Configure(plan)
			loaded := func(m *Manager) func() bool { return func() bool { return !m.Status("l")[0].Loading } }
			if status := m.Status("l")[0]; !status.Loading && status.Updated.IsZero() {
				t.Fatalf("status = %+v, want a first download under way", status)
			}
			eventually(t, "the download", loaded(m))
			first := m.Status("l")[0]
			if content(plan) != "first.example\n" || first.Error != "" || first.Updated.IsZero() || changes.Load() != 1 {
				t.Fatalf("content = %q, status = %+v, %d changes", content(plan), first, changes.Load())
			}

			// Asked again, a server that tells what it serves did not change sends nothing, and nothing is read again.
			makeDue(t, m, plan)
			eventually(t, "the refresh", loaded(m))
			wantFull, wantNot := 1, 1
			if !test.etag && !test.lastModified {
				wantFull, wantNot = 2, 0
			}
			if full, not := s.counts(); full != wantFull || not != wantNot || int(changes.Load()) != wantFull {
				t.Fatalf("%d downloads, %d unchanged, %d changes told", full, not, changes.Load())
			}
			m.Close()

			// The next start keeps to the interval.
			m, changes = newManager(t)
			m.Configure(plan)
			time.Sleep(50 * time.Millisecond)
			if full, not := s.counts(); full != wantFull || not != wantNot || m.Status("l")[0].Loading || m.Status("l")[0].Updated.IsZero() {
				t.Fatalf("a download within its interval was downloaded again: %+v", m.Status("l")[0])
			}
			s.set("second.example\n")
			makeDue(t, m, plan)
			eventually(t, "the new content", func() bool { return changes.Load() == 1 && loaded(m)() })
			if content(plan) != "second.example\n" || changes.Load() != 1 {
				t.Fatalf("content = %q, %d changes", content(plan), changes.Load())
			}
			// No temporary file is left behind.
			if files, _ := filepath.Glob(filepath.Join(dir, "*")); len(files) != 2 {
				t.Fatalf("files = %v, want the download and what is kept of it", files)
			}
		})
	}
}

// Refresh downloads what is not due yet, the targets of the group alone, and again when asked while it downloads.
func TestManagerRefreshes(t *testing.T) {
	s, other := newServer(t, "first.example\n"), newServer(t, "other.example\n")
	dir := t.TempDir()
	plan := listing(target(dir, s.URL))
	plan.Groups["o"] = []value.Target{target(dir, other.URL)}
	m, changes := newManager(t)
	m.Configure(plan)
	idle := func() bool { return !m.Status("l")[0].Loading && !m.Status("o")[0].Loading }
	eventually(t, "the downloads", idle)
	s.set("second.example\n")
	// The server answers only once the state was looked at, as the download may end before that else.
	s.mu.Lock()
	m.Refresh("l")
	loading := m.Status("l")[0].Loading
	s.mu.Unlock()
	if !loading {
		t.Error("the refresh is not told of")
	}
	eventually(t, "the refresh", idle)
	if content(plan) != "second.example\n" || changes.Load() != 3 {
		t.Fatalf("content = %q, %d changes", content(plan), changes.Load())
	}
	if full, not := other.counts(); full+not != 1 {
		t.Errorf("the other group was asked for %d times, want once", full+not)
	}
	m.Refresh("none")
	m.Close()
	m.Refresh("l")
	if m.Status("l")[0].Loading {
		t.Error("a closed Manager is refreshed")
	}
}

// A download is told to load until its last file was read, however the downloads and the reads overlap.
func TestManagerLoadsUntilAllIsRead(t *testing.T) {
	s := newServer(t, "first.example\n")
	s.etag = true
	reads := make(chan func(), 3)
	m := New(Options{Changed: func(done func()) { reads <- done }})
	t.Cleanup(m.Close)
	m.Configure(listing(target(t.TempDir(), s.URL)))
	first := <-reads
	// Asked again, the server tells that nothing changed, while the file is unread.
	// Updated does not tell that it did: the clock of Windows may read the same after both downloads.
	m.Refresh("l")
	m.mu.Lock()
	j := m.jobs[m.plan.Groups["l"][0].File]
	m.mu.Unlock()
	eventually(t, "the refresh", func() bool { return !j.underWay() })
	if full, not := s.counts(); full != 1 || not != 1 {
		t.Fatalf("%d downloads, %d unchanged, want one of each", full, not)
	}
	if !m.Status("l")[0].Loading {
		t.Error("it loads no more, with its file unread")
	}
	s.set("second.example\n")
	m.Refresh("l")
	second := <-reads
	first()
	first()
	if !m.Status("l")[0].Loading {
		t.Error("it loads no more, with its second file unread")
	}
	second()
	if m.Status("l")[0].Loading {
		t.Error("it loads with all read")
	}
}

// A refresh that a Configure interrupts is done as that has it.
func TestManagerRefreshesAfterAConfigure(t *testing.T) {
	entered, release := make(chan struct{}, 1), make(chan struct{})
	var asked atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if asked.Add(1) == 2 {
			entered <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		fmt.Fprintf(w, "answer%d.example\n", asked.Load())
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })
	plan := listing(target(t.TempDir(), server.URL))
	m, _ := newManager(t)
	m.Configure(plan)
	eventually(t, "the download", func() bool { return !m.Status("l")[0].Loading })
	m.Refresh("l")
	<-entered
	changed := target("", server.URL)
	changed.File, changed.Interval = plan.Groups["l"][0].File, 48*time.Hour
	m.Configure(listing(changed))
	if !m.Status("l")[0].Loading {
		t.Error("the refresh is not told of")
	}
	eventually(t, "the refresh", func() bool { return !m.Status("l")[0].Loading })
	if got := content(plan); got != "answer3.example\n" {
		t.Fatalf("content = %q, want that of the third answer", got)
	}
}

// Refreshes that fail do not put the next try off, as failures in a row do.
func TestManagerRefreshesDoNotPutTheNextTryOff(t *testing.T) {
	s := newServer(t, "")
	plan := listing(target(t.TempDir(), s.URL))
	m, _ := newManager(t)
	m.retry = time.Second
	m.Configure(plan)
	eventually(t, "the failure", func() bool { status := m.Status("l")[0]; return status.Error != "" && !status.Loading })
	for range 6 {
		m.Refresh("l")
		eventually(t, "the refresh", func() bool { return !m.Status("l")[0].Loading })
	}
	s.set("first.example\n")
	eventually(t, "the next try", func() bool { return content(plan) == "first.example\n" })
}

// It runs in a process of its own, as package http reads the environment once.
func TestManagerDownloadsThroughTheProxyOfTheEnvironment(t *testing.T) {
	const child = "BORED_TEST_DOWNLOAD"
	if os.Getenv(child) == "" {
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "proxied "+r.URL.String()) }))
		defer proxy.Close()
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
		cmd.Env = append(os.Environ(), child+"=1", "HTTP_PROXY="+proxy.URL, "http_proxy="+proxy.URL, "NO_PROXY=", "no_proxy=")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	m, _ := newManager(t)
	file := filepath.Join(t.TempDir(), "file")
	m.Configure(Plan{Groups: map[string][]value.Target{"a": {{URL: "http://list.invalid/x", File: file, Interval: time.Hour, MaxSize: 1024, Timeout: 5 * time.Second}}}})
	eventually(t, "the download through the proxy", func() bool {
		content, _ := os.ReadFile(file)
		return string(content) == "proxied http://list.invalid/x"
	})
}

// Failures in a row put the next try off, but by no more than an hour, or the interval.
func TestManagerWaitsAfterFailures(t *testing.T) {
	m, _ := newManager(t)
	for _, test := range []struct {
		failures       int
		interval, want time.Duration
	}{
		{0, 15 * 24 * time.Hour, time.Minute},
		{3, 15 * 24 * time.Hour, 8 * time.Minute},
		{6, 15 * 24 * time.Hour, time.Hour},
		{1000, 15 * 24 * time.Hour, time.Hour},
		{1000, 30 * time.Minute, 30 * time.Minute},
	} {
		if got := m.wait(test.failures, test.interval); got != test.want {
			t.Errorf("wait(%d, %v) = %v, want %v", test.failures, test.interval, got, test.want)
		}
	}
}

// A download that fails, or is no list, leaves the file as it was, and is tried again.
func TestManagerKeepsWhatItHasWhenADownloadFails(t *testing.T) {
	s := newServer(t, "first.example\n")
	plan := listing(target(filepath.Join(t.TempDir(), "cache"), s.URL))
	m, _ := newManager(t)
	m.retry = 20 * time.Millisecond
	m.Configure(plan)
	eventually(t, "the download", func() bool { return content(plan) != "" && !m.Status("l")[0].Loading })
	s.set("")
	makeDue(t, m, plan)
	// Once a download failed, the next one is tried soon.
	for _, fails := range [][2]string{{"", "404"}, {"<html>not a list</html>\n", "holds no entry"}} {
		body, want := fails[0], fails[1]
		s.set(body)
		eventually(t, want, func() bool { return strings.Contains(m.Status("l")[0].Error, want) })
		if content(plan) != "first.example\n" {
			t.Fatalf("content after %q = %q", body, content(plan))
		}
	}
	s.set("second.example\n")
	eventually(t, "the next try", func() bool { return content(plan) == "second.example\n" && m.Status("l")[0].Error == "" })
}

// What is due is downloaded again by itself: a file kept by an earlier version, which told no time, by its own.
func TestManagerDownloadsWhatIsDue(t *testing.T) {
	s := newServer(t, "new.example\n")
	plan := listing(target(filepath.Join(t.TempDir(), "cache"), s.URL))
	file := plan.Groups["l"][0].File
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("old.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * 24 * time.Hour)
	if err := os.Chtimes(file, old, old); err != nil {
		t.Fatal(err)
	}
	m, _ := newManager(t)
	m.Configure(plan)
	eventually(t, "the download", func() bool { return content(plan) == "new.example\n" })
}

// The sources of one URL share its download, which one of them that can read it is enough to keep.
func TestManagerSharesTheDownloadOfAURL(t *testing.T) {
	s := newServer(t, "payload:\n  - DOMAIN-SUFFIX,a.example\n")
	takes := target(t.TempDir(), s.URL)
	refuses := takes
	refuses.Check = func([]byte) error { return errors.New("no geosite.dat") }
	plan := listing(refuses, takes)
	m, _ := newManager(t)
	m.Configure(plan)
	eventually(t, "the download", func() bool { return content(plan) != "" && !m.Status("l")[0].Loading })
	if full, _ := s.counts(); full != 1 || m.Status("l")[1].Error != "" {
		t.Fatalf("%d downloads, %+v", full, m.Status("l"))
	}
	// A Configure without the URL ends its download.
	m.Configure(listing(value.Target{}))
	if len(m.jobs) != 0 || m.Status("l")[0] != (Status{}) {
		t.Fatalf("jobs = %v", m.jobs)
	}
}

func TestManagerBoundsADownload(t *testing.T) {
	stalled := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "stalled.example\n")
		w.(http.Flusher).Flush()
		<-stalled
	}))
	defer slow.Close()
	defer close(stalled)
	long := newServer(t, strings.Repeat("long.example\n", 100))
	for name, test := range map[string]struct{ url, want string }{"stalled": {slow.URL, "deadline"}, "long": {long.URL, "longer than"}} {
		bounded := target(t.TempDir(), test.url)
		bounded.MaxSize, bounded.Timeout = 1024, 500*time.Millisecond
		plan := listing(bounded)
		m, _ := newManager(t)
		m.Configure(plan)
		eventually(t, name, func() bool { return strings.Contains(m.Status("l")[0].Error, test.want) })
		if content(plan) != "" {
			t.Fatalf("%s: a cut download was kept", name)
		}
	}
}

// The URL that several groups name goes by the way of the first of them by name, as often as the most frequent of them
// asks, every time.
func TestManagerSharesByTheFirstGroup(t *testing.T) {
	shared := target(t.TempDir(), "http://127.0.0.1:1/list")
	groups := map[string][]value.Target{}
	for name, interval := range map[string]time.Duration{"d": 4, "b": 2, "a": 48, "c": 3} {
		shared.Way, shared.Interval = name, interval*time.Hour
		groups[name] = []value.Target{shared}
	}
	for range 50 {
		m := New(Options{Through: func(string) http.RoundTripper {
			return roundTripper(func(*http.Request) (*http.Response, error) { return nil, errors.New("not now") })
		}})
		m.Configure(Plan{Groups: groups})
		got := m.jobs[shared.File].target
		m.Close()
		if len(m.jobs) != 1 || got.Way != "a" || got.Interval != 2*time.Hour {
			t.Fatalf("target = %+v, want it by the way of the group a every two hours", got)
		}
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A group on demand is downloaded once it is asked for, each of its targets, by their way; what it is of is asked for once,
// and again as its key changes.
func TestManagerDownloadsAGroupOnceNeeded(t *testing.T) {
	var asked sync.Map
	var fail atomic.Bool
	fail.Store(true)
	// No server answers before the downloads were seen loading.
	seen := make(chan struct{})
	m := New(Options{
		Through: func(way string) http.RoundTripper {
			return roundTripper(func(r *http.Request) (*http.Response, error) {
				select {
				case <-seen:
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
				asked.Store(way+" "+r.URL.String(), true)
				response := httptest.NewRecorder()
				if fail.Load() {
					response.WriteHeader(http.StatusBadGateway)
				}
				_, _ = response.WriteString("database")
				return response.Result(), nil
			})
		},
		Changed: func(done func()) { done() },
	})
	m.retry = 20 * time.Millisecond
	t.Cleanup(m.Close)
	dir, told := t.TempDir(), 0
	urls := []string{"https://x.example/v4.gz", "https://x.example/v6.gz"}
	plan := func(key string, needed bool) Plan {
		return Plan{OnDemand: map[string]OnDemand{"databases": {Key: key, Needed: needed, Targets: func() []value.Target {
			told++
			var targets []value.Target
			for _, url := range urls {
				one := target(dir, url)
				one.Way = "p"
				targets = append(targets, one)
			}
			return targets
		}}}}
	}
	m.Configure(plan("a", false))
	if len(m.jobs) != 0 || told != 0 || len(m.Status("databases")) != 0 {
		t.Fatal("the databases are downloaded before anything asks for them")
	}
	m.Configure(plan("a", true))
	if status := m.Status("databases"); len(status) != 2 || !status[0].Loading || !status[1].Loading {
		t.Fatalf("databases = %+v, want them loading", status)
	}
	close(seen)
	every := func(ok func(Status) bool) func() bool {
		return func() bool {
			return !slices.ContainsFunc(m.Status("databases"), func(status Status) bool { return !ok(status) })
		}
	}
	eventually(t, "the failure", every(func(status Status) bool { return status.Error != "" }))
	fail.Store(false)
	eventually(t, "the databases", every(func(status Status) bool { return status.Error == "" && !status.Updated.IsZero() }))
	for _, url := range urls {
		if _, ok := asked.Load("p " + url); !ok {
			t.Errorf("%s was not asked for by the way", url)
		}
		if content, _ := os.ReadFile(value.CacheFile(dir, url)); string(content) != "database" {
			t.Errorf("%s = %q", url, content)
		}
	}
	// Needed once, it stays so.
	m.Configure(plan("a", false))
	if told != 1 || len(m.jobs) != 2 {
		t.Fatalf("the targets were asked for %d times, %d are downloaded", told, len(m.jobs))
	}
	m.Configure(plan("b", false))
	if told != 2 {
		t.Fatalf("the targets were asked for %d times as the key changed, want 2", told)
	}
	asks := New(Options{Through: m.options.Through})
	t.Cleanup(asks.Close)
	asks.Configure(plan("a", false))
	for range 2 {
		if asks.Need("databases"); len(asks.jobs) != 2 || told != 3 {
			t.Fatalf("%d downloads once they are needed, of targets asked for %d times", len(asks.jobs), told)
		}
	}
	other := New(Options{Through: m.options.Through})
	t.Cleanup(other.Close)
	if other.Configure(plan("a", true)); len(other.jobs) != 2 {
		t.Fatalf("%d downloads of a plan that needs them, want 2", len(other.jobs))
	}
}
