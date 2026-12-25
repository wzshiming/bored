package geoip

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"
)

// nameTimeout bounds one resolution.
const nameTimeout = 5 * time.Second

// ValidHost reports whether host looks like a DNS name, so that it is worth resolving.
func ValidHost(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// normalizeHost is host as names are asked for: in lower case, without a trailing dot.
func normalizeHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// systemQueryAddr looks addr up in reverse DNS with the system resolver.
var systemQueryAddr = abandoning(func(ctx context.Context, addr netip.Addr) ([]string, error) {
	return net.DefaultResolver.LookupAddr(ctx, addr.String())
})

// abandoning is query, but returns once ctx ends though query goes on, as one of reverse DNS on Windows does until the
// system gives up.
func abandoning(query func(ctx context.Context, addr netip.Addr) ([]string, error)) func(ctx context.Context, addr netip.Addr) ([]string, error) {
	return func(ctx context.Context, addr netip.Addr) ([]string, error) {
		type result struct {
			names []string
			err   error
		}
		done := make(chan result, 1)
		go func() {
			names, err := query(ctx, addr)
			done <- result{names, err}
		}()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case res := <-done:
			return res.names, res.err
		}
	}
}

// systemQueryHost resolves host with the system resolver.
func systemQueryHost(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}
