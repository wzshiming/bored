package lists

import (
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// counted registers a format of name that reads as FormatText does, and returns how many contents it read.
func counted(t *testing.T, name string) *atomic.Int32 {
	t.Helper()
	var reads atomic.Int32
	register(t, Format{Name: name, New: func(Options) (Decoder, error) {
		return func(r io.Reader, b *Builder) error {
			reads.Add(1)
			return decodeText(r, b)
		}, nil
	}})
	return &reads
}

// A Configure that reads a file slowly holds no Get up: the lists answer as they were until it returns.
func TestManagerGetDuringConfigure(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	register(t, Format{Name: "test_slow", New: func(Options) (Decoder, error) {
		return func(r io.Reader, b *Builder) error {
			entered <- struct{}{}
			<-release
			return decodeText(r, b)
		}, nil
	}})
	dir := t.TempDir()
	file := filepath.Join(dir, "slow.txt")
	if err := os.WriteFile(file, []byte("slow.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := New(nil)
	defer m.Close()
	// Before Close, which waits for Configure, when the test fails.
	var releasing sync.Once
	defer releasing.Do(func() { close(release) })
	m.Configure(asLists(map[string]legacy{
		"kept":    {Entries: []string{"kept.example"}},
		"changed": {Entries: []string{"before.example"}},
	}))
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.Configure(asLists(map[string]legacy{
			"kept":    {Entries: []string{"kept.example"}},
			"changed": {Entries: []string{"after.example"}},
			"slow":    {File: file, Format: "test_slow"},
		}))
	}()
	<-entered
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		for range 100 {
			_ = m.Get("kept")
			_ = m.Status()
		}
	}()
	select {
	case <-answered:
	case <-time.After(5 * time.Second):
		t.Fatal("Get waited for a Configure that reads a file")
	}
	if !has(m.Get("kept"), "kept.example") || !has(m.Get("changed"), "before.example") || m.Get("slow") != nil {
		t.Fatal("the lists are not those of before while Configure reads")
	}
	releasing.Do(func() { close(release) })
	<-done
	if !has(m.Get("changed"), "after.example") || has(m.Get("changed"), "before.example") || !has(m.Get("slow"), "slow.example") {
		t.Fatal("the lists are not those of the config once Configure returned")
	}
}

// A file that did not change since it was read is not read again by a Configure, and is read again once it
// changes.
func TestManagerReadsAFileOnceUnchanged(t *testing.T) {
	reads := counted(t, "test_counted")
	dir := t.TempDir()
	file := filepath.Join(dir, "corp.txt")
	if err := os.WriteFile(file, []byte("corp.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logged atomic.Int32
	m := New(func(string, int, SourceStatus) { logged.Add(1) })
	defer m.Close()
	config := asLists(map[string]legacy{"corp": {File: file, Format: "test_counted"}})
	m.Configure(config)
	updated := statusOf(t, m, "corp").Updated
	m.Configure(config)
	m.Configure(config)
	if got := reads.Load(); got != 1 {
		t.Fatalf("the file was read %d times by three Configures, want once", got)
	}
	if status := statusOf(t, m, "corp"); status.Entries != 1 || status.Error != "" || !status.Updated.Equal(updated) {
		t.Fatalf("status of a file not read again = %+v, want that of its read", status)
	}
	if got := logged.Load(); got != 1 {
		t.Fatalf("logged %d loads, want the one read", got)
	}

	// But by Refresh.
	if !m.Refresh("corp") || reads.Load() != 2 {
		t.Fatalf("Refresh read the file %d times in all, want it read again", reads.Load()-1)
	}
	if m.Refresh("none") || (*Manager)(nil).Refresh("corp") {
		t.Error("Refresh found a list there is none of")
	}

	// Of the same size, but changed later.
	if err := os.WriteFile(file, []byte("corp.exampl2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(file, later, later); err != nil {
		t.Fatal(err)
	}
	m.Configure(config)
	if got := reads.Load(); got != 3 || !has(m.Get("corp"), "corp.exampl2") {
		t.Fatalf("a changed file was not read again: %d reads", got)
	}

	// A file that could not be read is tried again.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	m.Configure(config)
	if err := os.WriteFile(file, []byte("back.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m.Configure(config)
	if !has(m.Get("corp"), "back.example") || statusOf(t, m, "corp").Error != "" {
		t.Fatal("a file back after it could not be read is not read again")
	}
}
