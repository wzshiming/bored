// Package download keeps what the configuration names by URL downloaded, each URL in the file its value.Target tells,
// from which it is read, at the next start too; it tells once one changed. It knows nothing of what the files are for.
// The section download is a config.Download, as what names a URL has one of its own.
package download

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"github.com/wzshiming/bored/internal/lib/log"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/httpseek"
)

const (
	// retryDelay is how long after a failed download the next one is tried, twice as long after each failure in a row, but
	// never longer than its interval or maxRetryDelay.
	retryDelay = time.Minute
	// maxRetryDelay has a download tried soon once the network is back, however long it was gone.
	maxRetryDelay = time.Hour
)

// Options configure a Manager.
type Options struct {
	// Through is the transport of the downloads that go by the way of a name.
	Through func(way string) http.RoundTripper
	// Changed has the files read again, as some changed, and then calls done. It is called off the lock of the Manager,
	// and must not wait for what is read.
	Changed func(done func())
}

// Plan is what is kept downloaded, in groups by name, as one for each list. The targets of one file share its download:
// it goes by the way of the first of them, the groups by name and those on demand last, as often as the most frequent of
// them asks, and is kept when one of them can read it.
type Plan struct {
	// Groups are the targets of each group in their order, see Manager.Status.
	Groups map[string][]value.Target
	// OnDemand are the groups that are downloaded only once they are needed, for what may be large.
	OnDemand map[string]OnDemand
}

// OnDemand is a group that is downloaded only once it is needed: from the first plan on whose Needed tells that it is, or
// from Manager.Need.
type OnDemand struct {
	Needed bool
	// Targets tells the targets of the group. It is called once the group is needed, and again only when Key, which is
	// comparable, changed.
	Targets func() []value.Target
	Key     any
}

// Manager keeps the files of a Plan downloaded, in the background.
type Manager struct {
	options Options
	direct  http.RoundTripper
	retry   time.Duration

	mu     sync.Mutex
	closed bool
	plan   Plan
	jobs   map[string]*job
	// needed are the groups on demand that were needed once, and demanded those of the plan that are.
	needed   map[string]bool
	demanded map[string]demanded
	running  sync.WaitGroup
}

// demanded are the targets of a group on demand, told by key.
type demanded struct {
	key     any
	targets []value.Target
}

// Status is the state of a download.
type Status struct {
	// Updated is when the file was last downloaded, or found unchanged; zero before the first time.
	Updated time.Time
	// Error is why the last download failed; the file is that of before.
	Error string
	// Loading tells that it is being downloaded, or is about to be.
	Loading bool
}

// job downloads a target until its context ends.
type job struct {
	// target is without its Check, which checks holds with those of the other targets of the file.
	target value.Target
	stop   context.CancelFunc
	// now has it downloaded without waiting for when it is due.
	now chan struct{}

	mu     sync.Mutex
	checks []func(content []byte) error
	// status is without Loading, which what follows tells: asked, that it is to be downloaded at once; fetching, that it
	// is being downloaded; and unread, how many of its files were told of and not read yet.
	status   Status
	asked    bool
	fetching bool
	unread   int
}

// New returns a Manager that downloads nothing until Configure.
func New(options Options) *Manager {
	return &Manager{
		options: options, direct: http.DefaultTransport.(*http.Transport).Clone(), retry: retryDelay,
		jobs: map[string]*job{}, needed: map[string]bool{}, demanded: map[string]demanded{},
	}
}

// Configure has m download what p tells, in place of what the plan before told. A download that did not change goes on.
func (m *Manager) Configure(p Plan) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.plan = p
	for name, group := range p.OnDemand {
		if group.Needed {
			m.needed[name] = true
		}
	}
	m.sync()
}

// shared is the download of a file, and the checks of the targets that share it.
type shared struct {
	target value.Target
	checks []func(content []byte) error
}

// sync starts and stops the jobs as the plan has them. Call it with mu held.
func (m *Manager) sync() {
	if m.closed {
		return
	}
	files := map[string]*shared{}
	for _, targets := range value.Sorted(m.plan.Groups) {
		share(files, targets)
	}
	m.demand()
	for _, group := range value.Sorted(m.demanded) {
		share(files, group.targets)
	}
	// interrupted are the files whose download is under way, or was asked for: the job that takes over does it.
	interrupted := map[string]bool{}
	for file, j := range m.jobs {
		if f := files[file]; f == nil || !reflect.DeepEqual(f.target, j.target) {
			j.stop()
			delete(m.jobs, file)
			interrupted[file] = j.underWay()
		}
	}
	for file, f := range files {
		if j, ok := m.jobs[file]; ok {
			j.mu.Lock()
			j.checks = f.checks
			j.mu.Unlock()
			continue
		}
		ctx, stop := context.WithCancel(context.Background())
		j := &job{target: f.target, stop: stop, checks: f.checks, now: make(chan struct{}, 1)}
		j.status.Updated = readMeta(file).Checked
		j.asked = interrupted[file] || !time.Now().Before(j.due())
		m.jobs[file] = j
		m.running.Go(func() { m.run(ctx, j) })
	}
}

// share adds the targets that are downloaded to files, those of a file that is there already sharing its download.
func share(files map[string]*shared, targets []value.Target) {
	for _, t := range targets {
		if t.URL == "" {
			continue
		}
		check := t.Check
		t.Check = nil
		f := files[t.File]
		if f == nil {
			f = &shared{target: t}
			files[t.File] = f
		}
		f.target.Interval = min(f.target.Interval, t.Interval)
		if check != nil {
			f.checks = append(f.checks, check)
		}
	}
}

// demand has demanded hold the targets of the groups on demand of the plan that are needed. Call it with mu held.
func (m *Manager) demand() {
	next := map[string]demanded{}
	for name, group := range m.plan.OnDemand {
		if !m.needed[name] {
			continue
		}
		held, ok := m.demanded[name]
		if !ok || held.key != group.Key {
			held = demanded{key: group.Key, targets: group.Targets()}
		}
		next[name] = held
	}
	m.demanded = next
}

// Need has the group on demand called name downloaded from now on, as though the plan told that it is Needed.
func (m *Manager) Need(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.needed[name] {
		m.needed[name] = true
		m.sync()
	}
}

// Status is the state of the downloads of the group called name, one for each of its targets in their order, zero for one
// that is not downloaded; none for a group on demand that was not needed yet.
func (m *Manager) Status(name string) []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	var all []Status
	for _, t := range m.group(name) {
		var status Status
		if j := m.jobs[t.File]; j != nil {
			status = j.get()
		}
		all = append(all, status)
	}
	return all
}

// Refresh has the targets of the group called name downloaded again now, without waiting for it.
func (m *Manager) Refresh(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	for _, t := range m.group(name) {
		if j := m.jobs[t.File]; j != nil {
			j.ask()
		}
	}
}

// group are the targets of the group called name. Call it with mu held.
func (m *Manager) group(name string) []value.Target {
	if targets, ok := m.plan.Groups[name]; ok {
		return targets
	}
	return m.demanded[name].targets
}

// Close ends the downloads and waits for them: nothing is written once it returns.
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	for _, j := range m.jobs {
		j.stop()
	}
	m.mu.Unlock()
	m.running.Wait()
}

func (j *job) get() Status {
	j.mu.Lock()
	defer j.mu.Unlock()
	status := j.status
	status.Loading = j.asked || j.fetching || j.unread != 0
	return status
}

// underWay tells whether j is being downloaded, or is to be at once.
func (j *job) underWay() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.asked || j.fetching
}

// ask has j downloaded at once, or again once the download under way ended.
func (j *job) ask() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.asked = true
	select {
	case j.now <- struct{}{}:
	default:
	}
}

// begin tells that j is being downloaded, which answers all who asked until now.
func (j *job) begin() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.asked, j.fetching = false, true
	select {
	case <-j.now:
	default:
	}
}

// end tells how the download of j ended, and when, unless with err. Its file is unread until the function it returns is
// called, when changed.
func (j *job) end(now time.Time, changed bool, err error) (read func()) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.fetching = false
	if err != nil {
		j.status.Error = err.Error()
		return nil
	}
	j.status.Updated, j.status.Error = now, ""
	if !changed {
		return nil
	}
	j.unread++
	return sync.OnceFunc(func() {
		j.mu.Lock()
		defer j.mu.Unlock()
		j.unread--
	})
}

// due is when j is downloaded next: at once when it never was.
func (j *job) due() time.Time {
	if updated := j.get().Updated; !updated.IsZero() {
		return updated.Add(j.target.Interval)
	}
	return time.Time{}
}

// run keeps the file of j no older than its interval, until ctx ends.
func (m *Manager) run(ctx context.Context, j *job) {
	next, failures := j.due(), 0
	if j.underWay() {
		next = time.Time{}
	}
	for {
		timer := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-j.now:
			timer.Stop()
			// Who asks does not put the next try off.
			failures = 0
		case <-timer.C:
		}
		j.begin()
		changed, err := m.fetch(ctx, j)
		if failed, ok := errors.AsType[*url.Error](err); ok {
			// It tells the URL, maybe one it was redirected to.
			failed.URL = withoutSecrets(failed.URL)
		}
		if ctx.Err() != nil {
			return
		}
		now := time.Now()
		changed = changed && m.options.Changed != nil
		read := j.end(now, changed, err)
		if err != nil {
			log.Error(err, "Download", "url", withoutSecrets(j.target.URL), "way", j.target.Way)
			next = now.Add(m.wait(failures, j.target.Interval))
			failures++
			continue
		}
		failures, next = 0, now.Add(j.target.Interval)
		log.Info("Download", "url", withoutSecrets(j.target.URL), "way", j.target.Way, "changed", changed)
		if changed {
			m.options.Changed(read)
		}
	}
}

// wait is how long after a failed download, which failures in a row came before, one of interval is tried again.
func (m *Manager) wait(failures int, interval time.Duration) time.Duration {
	return min(m.retry<<min(failures, 16), maxRetryDelay, interval)
}

// fetch downloads j into its file, and tells whether it changed. What its sources cannot read is refused, and the file
// left as it was.
func (m *Manager) fetch(ctx context.Context, j *job) (changed bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, j.target.Timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, j.target.URL, nil)
	if err != nil {
		return false, err
	}
	kept := readMeta(j.target.File)
	if _, err := os.Stat(j.target.File); err != nil {
		kept = meta{}
	}
	if kept.ETag != "" {
		request.Header.Set("If-None-Match", kept.ETag)
	}
	if kept.LastModified != "" {
		request.Header.Set("If-Modified-Since", kept.LastModified)
	}
	transport := m.direct
	if j.target.Way != "" {
		transport = m.options.Through(j.target.Way)
	}
	if j.target.Resumes {
		transport = httpseek.NewMustReaderTransport(transport, httpseek.RetryWithBackoff(5, time.Second))
	}
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return false, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotModified && (kept.ETag != "" || kept.LastModified != "") {
		kept.Checked = time.Now()
		return false, writeMeta(j.target.File, kept)
	}
	if response.StatusCode != http.StatusOK {
		return false, fmt.Errorf("unexpected status %s for %s", response.Status, withoutSecrets(j.target.URL))
	}
	if err := j.keep(response.Body); err != nil {
		return false, err
	}
	return true, writeMeta(j.target.File, meta{ETag: response.Header.Get("ETag"), LastModified: response.Header.Get("Last-Modified"), Checked: time.Now()})
}

// keep makes body the file of j at once, by a temporary file next to it, unless none of its sources can read it.
func (j *job) keep(body io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(j.target.File), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(j.target.File), filepath.Base(j.target.File)+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	written, err := io.Copy(tmp, io.LimitReader(body, j.target.MaxSize+1))
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if written > j.target.MaxSize {
		return fmt.Errorf("%s is longer than %d bytes", withoutSecrets(j.target.URL), j.target.MaxSize)
	}
	if err := j.check(tmp.Name()); err != nil {
		return err
	}
	// The validators of the file before go first, so that they are never taken for those of this one.
	if err := os.Remove(metaFile(j.target.File)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(tmp.Name(), j.target.File)
}

// check reports why none of the sources of j can read file.
func (j *job) check(file string) error {
	j.mu.Lock()
	checks := j.checks
	j.mu.Unlock()
	if len(checks) == 0 {
		return nil
	}
	content, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var first error
	for _, check := range checks {
		err := check(content)
		if err == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	return first
}

// meta is what is kept of a download beside its file: the validators its server told, by which it is asked whether the
// file changed since, and when it was last downloaded or found unchanged.
type meta struct {
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	Checked      time.Time `json:"checked,omitzero"`
}

func metaFile(file string) string { return file + ".meta" }

// readMeta returns what is kept of the download in file, zero when there is none. A file kept without telling when it
// was downloaded, as earlier versions did, was when it was last changed.
func readMeta(file string) meta {
	info, err := os.Stat(file)
	if err != nil {
		return meta{}
	}
	var kept meta
	if content, err := os.ReadFile(metaFile(file)); err == nil {
		_ = json.Unmarshal(content, &kept)
	}
	if kept.Checked.IsZero() {
		kept.Checked = info.ModTime()
	}
	return kept
}

func writeMeta(file string, kept meta) error {
	content, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	return os.WriteFile(metaFile(file), content, 0o644)
}
