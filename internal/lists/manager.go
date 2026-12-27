package lists

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/wzshiming/bored/config"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/bored/internal/dns/hosts"

	"github.com/wzshiming/bored/internal/ways/route"
)

// MaxSize is the most bytes a source may have; a longer one fails.
const MaxSize = 64 << 20

// List is a list: Entries, and what each of its Sources holds, so that one list can gather the rules of one kind from
// several places.
type List struct {
	// Entries are entries of FormatText; one that starts with "!" is an exception, which no source holds either.
	Entries []string
	// Sources are the files of the list.
	Sources []Source
}

// Source is a file of a list, in a format.
type Source struct {
	// File is the path of a file to read, as it is: the caller resolves it.
	File string
	// Downloaded tells that File is kept downloaded: while there is none, the source holds nothing, which is no
	// error, and it was updated when File was.
	Downloaded bool
	// Format names the format of File; empty tells it by the content, see FormatAuto.
	Format string
	// Options are the options of that format, which it defines, see Format.New.
	Options Options
}

// Check reports why l is no list.
func (l List) Check() error {
	if len(l.Entries) == 0 && len(l.Sources) == 0 {
		return errors.New("has neither entries nor sources")
	}
	for i, entry := range l.Entries {
		var b Builder
		if !b.Text(entry) {
			return config.Errorf("entries[%d] %q is no address, CIDR or domain", i, entry)
		}
	}
	for i, source := range l.Sources {
		if err := source.Check(); err != nil {
			return config.Errorf("sources[%d] %w", i, err)
		}
	}
	return nil
}

// Check reports why s is not a source of a list.
func (s Source) Check() error {
	if s.File == "" {
		return errors.New("has no file")
	}
	_, err := newDecoder(s.Format, s.Options)
	return err
}

// Status is the state of a list.
type Status struct {
	Name string `json:"name"`
	// Entries is the number of entries the list holds: its own and those read of its sources.
	Entries int `json:"entries"`
	// Sources are the states of its sources, in their order.
	Sources []SourceStatus `json:"sources,omitempty"`
}

// SourceStatus is the state of a source of a list.
type SourceStatus struct {
	// Entries is the number of entries read of it.
	Entries int `json:"entries"`
	// Ignored is the number of its entries that are well written but tell what a connection is not matched by, as the
	// rules of a blocker that hide a part of a page, and are left out.
	Ignored int `json:"ignored,omitempty"`
	// Skipped is the number of its entries that could not be read.
	Skipped int `json:"skipped,omitempty"`
	// Format is the format it was read in, which it told when its source names none.
	Format string `json:"format,omitempty"`
	// Updated is when its file was read, or downloaded when it is; zero before the first time.
	Updated time.Time `json:"updated,omitzero"`
	// Error is why the last read or download failed; the source holds what it held before.
	Error string `json:"error,omitempty"`
	// Loading tells that it is being downloaded, or is about to be; the Manager itself never says so.
	Loading bool `json:"loading,omitempty"`
}

// Manager holds the lists of a config, see New. A nil Manager holds none, and takes none.
type Manager struct {
	// log, unless nil, is told what becomes of each load of a source of a list, by the name of the list and the index
	// of the source.
	log func(name string, source int, status SourceStatus)
	// hosts tells that the lists are hosts files, see NewHosts.
	hosts bool

	// lists are the lists by name, a map that is never changed once stored but replaced whole, so that Get, which the
	// routes ask for every list condition of every connection, waits for no Configure.
	lists atomic.Pointer[map[string]*list]

	// mu is held by Configure, Refresh and Close all along, which so come one after the other, and guards what follows
	// and the files read of the sources, see source.read.
	mu     sync.Mutex
	closed bool
}

// list is one list of a Manager.
type list struct {
	name string
	// key tells the list apart from another: a Configure with the same keeps the list.
	key string
	// entries are what its Entries hold, and except what they except, nil for none.
	entries route.Condition
	except  route.Condition
	count   int
	sources []*source
	// held is what the list holds, never nil.
	held atomic.Pointer[route.Condition]
	// hosts are the hosts files of its sources, in their order, of a list of NewHosts.
	hosts atomic.Pointer[hosts.Sources]
	// composing guards held while it is put together of the sources.
	composing sync.Mutex
	// hostsFiles tells that the sources are hosts files, see NewHosts.
	hostsFiles bool
}

// source is a source of a list.
type source struct {
	list  *list
	index int
	Source
	// decode reads the content of the file; nil for a format that cannot.
	decode Decoder
	// held is what the source holds, nil until it is read, and table the same of a source of a hosts file.
	held  atomic.Pointer[holding]
	table atomic.Pointer[hosts.Table]
	// read is the file as it was when it was last read into the source, zero when the last read failed: a file that is
	// still so is not read again but by Refresh. It is guarded by the mu of the Manager.
	read   fileStamp
	mu     sync.Mutex
	status SourceStatus
}

// New returns a Manager without lists, which tells log, unless nil, of every load of a source.
func New(log func(name string, source int, status SourceStatus)) *Manager {
	m := &Manager{log: log}
	m.lists.Store(&map[string]*list{})
	return m
}

// fileStamp is a file as its size and the time it was changed tell it.
type fileStamp struct {
	size    int64
	modTime time.Time
}

// stampOf returns the stamp of the file info tells of.
func stampOf(info os.FileInfo) fileStamp {
	return fileStamp{size: info.Size(), modTime: info.ModTime()}
}

// Get returns the list name as it is now, for the routes to match, see route.Env: nil for a name that is no list, and
// a list of its entries alone for one whose sources were not read yet. It is a *route.Set when its one part is.
func (m *Manager) Get(name string) route.Condition {
	if m == nil {
		return nil
	}
	l := m.list(name)
	if l == nil {
		return nil
	}
	return *l.held.Load()
}

// list returns the list name, nil for none, without waiting for a Configure.
func (m *Manager) list(name string) *list {
	if lists := m.lists.Load(); lists != nil {
		return (*lists)[name]
	}
	return nil
}

// Status returns the state of every list, sorted by name.
func (m *Manager) Status() []Status {
	if m == nil {
		return nil
	}
	var lists []*list
	if all := m.lists.Load(); all != nil {
		lists = slices.Collect(maps.Values(*all))
	}
	statuses := make([]Status, 0, len(lists))
	for _, l := range lists {
		status := Status{Name: l.name, Entries: l.count}
		for _, s := range l.sources {
			s.mu.Lock()
			source := s.status
			s.mu.Unlock()
			status.Entries += source.Entries
			status.Sources = append(status.Sources, source)
		}
		statuses = append(statuses, status)
	}
	slices.SortFunc(statuses, func(a, b Status) int { return strings.Compare(a.Name, b.Name) })
	return statuses
}

// Configure makes lists, by name, the lists of m. A list that did not change keeps what it holds; its files are read
// again, those that changed since they were read. The files are read before it returns, so that the lists hold them at
// once. Until it returns, Get answers with the lists as they were.
func (m *Manager) Configure(lists map[string]List) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	old := *m.lists.Load()
	next := make(map[string]*list, len(lists))
	for name, config := range lists {
		key, _ := json.Marshal(config)
		if l, ok := old[name]; ok && l.key == string(key) {
			for _, s := range l.sources {
				if s.decode != nil {
					m.readFile(s, false)
				}
			}
			next[name] = l
			continue
		}
		l := &list{name: name, key: string(key), hostsFiles: m.hosts}
		var entries Builder
		for _, entry := range config.Entries {
			if entries.Text(entry) {
				l.count++
			}
		}
		l.entries = entries.set.Build()
		if !entries.except.empty() {
			l.except = entries.except.build()
		}
		for i, config := range config.Sources {
			l.sources = append(l.sources, &source{list: l, index: i, Source: config})
		}
		l.compose()
		next[name] = l
		for _, s := range l.sources {
			decode, err := m.decoder(s.Source)
			if err != nil {
				// What Source.Check refuses: the source holds nothing.
				_ = m.load(s, nil, time.Time{}, err)
				continue
			}
			s.decode = decode
			m.readFile(s, false)
		}
	}
	m.lists.Store(&next)
}

// compose puts what l holds together: its entries and what its sources hold, without what its entries or any of its
// sources except; or the hosts files of its sources, in their order.
func (l *list) compose() {
	l.composing.Lock()
	defer l.composing.Unlock()
	if l.hostsFiles {
		var files hosts.Sources
		for _, s := range l.sources {
			if table := s.table.Load(); table != nil {
				files = append(files, table)
			}
		}
		l.hosts.Store(&files)
	}
	var parts, excepts []route.Condition
	if l.count != 0 {
		parts = append(parts, l.entries)
	}
	if l.except != nil {
		excepts = append(excepts, l.except)
	}
	for _, s := range l.sources {
		if held := s.held.Load(); held != nil {
			parts = append(parts, held.list)
			if held.except != nil {
				excepts = append(excepts, held.except)
			}
		}
	}
	var held route.Condition
	switch len(parts) {
	case 0:
		held = l.entries
	case 1:
		held = parts[0]
	default:
		held = route.Any(parts...)
	}
	switch len(excepts) {
	case 0:
	case 1:
		held = excepting{list: held, except: excepts[0]}
	default:
		held = excepting{list: held, except: route.Any(excepts...)}
	}
	l.held.Store(&held)
}

// Refresh reads the files of the list called name again now, those that did not change included, and tells whether there is
// such a list.
func (m *Manager) Refresh(name string) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.list(name)
	if l == nil || m.closed {
		return false
	}
	for _, s := range l.sources {
		if s.decode != nil {
			m.readFile(s, true)
		}
	}
	return true
}

// Close has m hold its lists as they are and take no other.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
}

// build returns what s holds with content, what its format reads of it, with how many entries of it were read,
// ignored and not understood, and the format it was read in.
func (s *source) build(content []byte) (held holding, counted tally, format string, err error) {
	var b Builder
	format, err = s.decodeInto(content, &b)
	if err != nil {
		return holding{}, b.tally, format, err
	}
	return b.holding(), b.tally, format, nil
}

// decodeInto decodes content into b by the format of s, and returns the format it was read in. What a format cannot
// bear of a content, which anyone may serve, fails the load, not the process.
func (s *source) decodeInto(content []byte, b *Builder) (format string, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("the format failed on the content: %v", recovered)
		}
	}()
	b.format = s.Format
	err = s.decode(bytes.NewReader(content), b)
	return b.format, err
}

// check reports why content, which t counts the entries of, is no list, as the page of an error served in place of it.
func (t tally) check(content []byte) error {
	if t.read == 0 && len(bytes.TrimSpace(content)) != 0 {
		switch {
		case t.skipped != 0:
			return errors.New("holds no entry that could be read")
		case t.ignored != 0:
			return errors.New("holds no entry a connection is matched by")
		}
	}
	return nil
}

// CheckContent reports why content cannot be read as a source of format and options, for a download that is
// no list to be refused, and the one before kept.
func CheckContent(format string, options Options, content []byte) error {
	s := source{Source: Source{Format: format, Options: options}}
	var err error
	if s.decode, err = newDecoder(format, options); err != nil {
		return err
	}
	_, counted, _, err := s.build(content)
	if err != nil {
		return err
	}
	return counted.check(content)
}

// CheckHosts is CheckContent of a hosts file.
func CheckHosts(content []byte) error {
	_, counted, err := buildHosts(content)
	if err != nil {
		return err
	}
	return counted.check(content)
}

// load makes content, read at updated, what s holds; a content that cannot be read, or err, why it could not be got,
// leaves s as it is but for its status.
func (m *Manager) load(s *source, content []byte, updated time.Time, err error) error {
	var held holding
	var table *hosts.Table
	var counted tally
	var format string
	switch {
	case err != nil:
	case s.list.hostsFiles:
		table, counted, err = buildHosts(content)
		format = formatHosts
	default:
		held, counted, format, err = s.build(content)
	}
	if err == nil {
		err = counted.check(content)
	}
	s.mu.Lock()
	if err != nil {
		s.status.Error = err.Error()
	} else {
		if table != nil {
			s.table.Store(table)
		} else {
			s.held.Store(&held)
		}
		s.status = SourceStatus{Entries: counted.read, Ignored: counted.ignored, Skipped: counted.skipped, Format: format, Updated: updated}
	}
	status := s.status
	s.mu.Unlock()
	if err == nil {
		s.list.compose()
	}
	if m.log != nil {
		m.log(s.list.name, s.index, status)
	}
	return err
}

// readFile reads the file of s into it, but not when it is as it was when it was last read into s, which then holds
// what it held, unless it is to be read again all the same. m is locked.
func (m *Manager) readFile(s *source, again bool) {
	// Before the file is read, so that a change while it is, is not taken for what was read.
	info, err := os.Stat(s.File)
	if s.Downloaded && errors.Is(err, os.ErrNotExist) {
		return
	}
	if err == nil && !again && s.read != (fileStamp{}) && stampOf(info) == s.read {
		return
	}
	var content []byte
	if err == nil {
		content, err = os.ReadFile(s.File)
	}
	if err == nil && len(content) > MaxSize {
		err = fmt.Errorf("%s is longer than %d bytes", s.File, MaxSize)
	}
	s.read = fileStamp{}
	updated := time.Now()
	if s.Downloaded && err == nil {
		updated = info.ModTime()
	}
	if m.load(s, content, updated, err) == nil {
		s.read = stampOf(info)
	}
}
