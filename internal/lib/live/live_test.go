package live

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func value(v string) func(context.Context) (string, error) {
	return func(context.Context) (string, error) { return v, nil }
}

func build(t *testing.T, s *Slot[string], v string) *Next[string] {
	t.Helper()
	next, err := s.Build(value(v))
	if err != nil {
		t.Fatal(err)
	}
	return next
}

func TestAPartReplacedLastsAsLongAsItIsUsed(t *testing.T) {
	var over []string
	s := New(t.Context(), func(v string) { over = append(over, v) })
	build(t, s, "a").Take(false)
	first, ctx, done := s.Use()
	_, _, doneToo := s.Use()
	build(t, s, "b").Take(false)
	if now, _, release := s.Use(); first != "a" || now != "b" {
		t.Fatalf("used %q, then %q", first, now)
	} else {
		release()
	}
	done()
	if ctx.Err() != nil || len(over) != 0 {
		t.Fatalf("over %q while a is used", over)
	}
	doneToo()
	if ctx.Err() == nil || !slices.Equal(over, []string{"a"}) {
		t.Fatalf("over %q once a is not used", over)
	}
	// One nothing uses is over at once.
	build(t, s, "c").Take(false)
	if !slices.Equal(over, []string{"a", "b"}) {
		t.Fatalf("over %q", over)
	}
}

func TestAPartCutIsOverAtOnce(t *testing.T) {
	var over []string
	s := New(t.Context(), func(v string) { over = append(over, v) })
	build(t, s, "a").Take(false)
	_, ctx, done := s.Use()
	build(t, s, "b").Take(false)
	s.Use()
	build(t, s, "c").Take(true)
	if slices.Sort(over); ctx.Err() == nil || !slices.Equal(over, []string{"a", "b"}) {
		t.Fatalf("over %q once a and b are cut", over)
	}
	done()
	if len(over) != 2 {
		t.Fatalf("over %q, want each once", over)
	}
}

func TestAPartNotTakenChangesNothing(t *testing.T) {
	var over []string
	s := New(t.Context(), func(v string) { over = append(over, v) })
	build(t, s, "a").Take(false)
	failed := errors.New("no")
	if _, err := s.Build(func(context.Context) (string, error) { return "", failed }); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	build(t, s, "b").Drop()
	if now, _, _ := s.Use(); now != "a" || !slices.Equal(over, []string{"b"}) {
		t.Fatalf("uses %q, over %q", now, over)
	}
	s.Close()
	if !slices.Equal(over, []string{"b", "a"}) {
		t.Fatalf("over %q once closed", over)
	}
}
