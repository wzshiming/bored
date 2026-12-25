package geoip

import (
	"context"
	"errors"
	"net/netip"
)

// The lookups below block until they have the answer, as the routes need it.

var (
	// ErrDisabled is returned by Resolve while IP location is turned off.
	ErrDisabled = errors.New("geoip: IP location is disabled")
	// ErrNamesDisabled is returned by ResolveHost while resolving names is turned off.
	ErrNamesDisabled = errors.New("geoip: resolving host names is disabled")
)

// Resolve looks addr, a public address, up now, waiting for the databases to be unpacked on first use.
func (r *Resolver) Resolve(ctx context.Context, addr netip.Addr) (Info, error) {
	addr = addr.Unmap()
	r.mu.Lock()
	l := r.readers
	r.mu.Unlock()
	if l == nil {
		return Info{}, ErrDisabled
	}
	// What no database could tell is asked anew.
	if answer, ok := r.known(addr); ok && (answer.err == nil || answer.value != (Info{})) {
		return answer.value, nil
	}
	type result struct {
		info Info
		err  error
	}
	done := make(chan result, 1)
	go func() {
		info, err := r.resolve(l, addr)
		done <- result{info, err}
	}()
	select {
	case <-ctx.Done():
		return Info{}, ctx.Err()
	case res := <-done:
		return res.info, res.err
	}
}

// ResolveHost resolves host on this machine now.
func (r *Resolver) ResolveHost(ctx context.Context, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	enabled := r.readers != nil && r.settings.ResolveNames
	r.mu.Unlock()
	if !enabled {
		return nil, ErrNamesDisabled
	}
	return r.LookupHost(ctx, host)
}

// LookupHost is ResolveHost whether or not resolving names is turned off, for a name the caller may have resolved.
func (r *Resolver) LookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, nameTimeout)
	defer cancel()
	return r.queryHost(ctx, normalizeHost(host))
}
