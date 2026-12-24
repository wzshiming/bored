// Package live lets a reload replace a part of what runs while the rest of it, and what already goes through the part
// replaced, goes on.
package live

import (
	"context"
	"sync"
)

// Slot holds a part of what runs, the one of the moment. Another one takes its place with Next.Take: what uses the part
// from then on gets the new one, and what uses the one before keeps that until it is done.
type Slot[T any] struct {
	ctx    context.Context
	cancel context.CancelFunc
	over   func(T)

	mu      sync.Mutex
	current *part[T]
	// parts are those that are not over yet.
	parts map[*part[T]]struct{}
}

// part is a value of a Slot, in use until ctx ends.
type part[T any] struct {
	value    T
	ctx      context.Context
	cancel   context.CancelFunc
	users    int
	replaced bool
}

// New returns an empty Slot, whose parts are all over once ctx ended and Close was called. over, unless nil, is called
// with each part once it is over.
func New[T any](ctx context.Context, over func(T)) *Slot[T] {
	ctx, cancel := context.WithCancel(ctx)
	return &Slot[T]{ctx: ctx, cancel: cancel, over: over, parts: map[*part[T]]struct{}{}}
}

// Next is a part that is built and not yet used.
type Next[T any] struct {
	slot *Slot[T]
	part *part[T]
}

// Build builds another part, whose ctx ends once it is over: replaced and no longer used. It is to be taken or dropped.
func (s *Slot[T]) Build(build func(ctx context.Context) (T, error)) (*Next[T], error) {
	ctx, cancel := context.WithCancel(s.ctx)
	value, err := build(ctx)
	if err != nil {
		cancel()
		return nil, err
	}
	p := &part[T]{value: value, ctx: ctx, cancel: cancel}
	s.mu.Lock()
	s.parts[p] = struct{}{}
	s.mu.Unlock()
	return &Next[T]{slot: s, part: p}, nil
}

// Take has the part take the place of the one before. That is over once what uses it is done; with cut it is at once, as
// are those from before it that are still in use.
func (n *Next[T]) Take(cut bool) {
	s := n.slot
	s.mu.Lock()
	before := s.current
	s.current = n.part
	var ends []*part[T]
	if before != nil {
		before.replaced = true
		if before.users == 0 {
			ends = append(ends, before)
		}
	}
	if cut {
		for p := range s.parts {
			if p.replaced {
				ends = append(ends, p)
			}
		}
	}
	s.mu.Unlock()
	for _, p := range ends {
		s.end(p)
	}
}

// Drop has the part never be used.
func (n *Next[T]) Drop() { n.slot.end(n.part) }

// Use returns the part of the moment, in use until done is called, once. ctx ends when it is over before that: s closed or
// the part was cut. A part has to have been taken before.
func (s *Slot[T]) Use() (value T, ctx context.Context, done func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.current
	p.users++
	return p.value, p.ctx, func() { s.release(p) }
}

func (s *Slot[T]) release(p *part[T]) {
	s.mu.Lock()
	p.users--
	ends := p.replaced && p.users == 0
	s.mu.Unlock()
	if ends {
		s.end(p)
	}
}

// end has p be over, unless it is already.
func (s *Slot[T]) end(p *part[T]) {
	s.mu.Lock()
	_, on := s.parts[p]
	delete(s.parts, p)
	s.mu.Unlock()
	if !on {
		return
	}
	p.cancel()
	if s.over != nil {
		s.over(p.value)
	}
}

// Close has every part be over, those in use included.
func (s *Slot[T]) Close() {
	s.cancel()
	s.mu.Lock()
	parts := make([]*part[T], 0, len(s.parts))
	for p := range s.parts {
		parts = append(parts, p)
	}
	s.mu.Unlock()
	for _, p := range parts {
		s.end(p)
	}
}
