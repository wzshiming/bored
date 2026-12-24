package capture

import (
	"errors"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"github.com/wzshiming/netflow/netset"
	tproxybypass "github.com/wzshiming/tproxy/bypass"
)

// TestSocketsFollowTheRoutesOfTheTUN has the TUN come up and stop while the capture runs: the sockets are checked against its
// routes as they are at each dial.
func TestSocketsFollowTheRoutesOfTheTUN(t *testing.T) {
	var routes netset.Prefixes
	s := NewSockets(tproxybypass.Mark{}, func() netset.Prefixes { return routes })
	bound := errors.New("bound off the TUN")
	s.bind = func(_, address string, _ syscall.RawConn) error {
		if routes.Contains(netip.MustParseAddrPort(address).Addr()) {
			return bound
		}
		return nil
	}
	mark := s.dialer(s.mark).Control
	if mark == nil {
		t.Fatal("the sockets are not marked")
	}
	for _, on := range []bool{false, true, false} {
		if routes = (netset.Prefixes{}); on {
			routes = netset.PrefixesOf(netip.MustParsePrefix("127.0.0.0/8"))
		}
		_, err := s.ListenPacketTo(t.Context(), "udp", "127.0.0.1:0", "127.0.0.1:9")
		// Without privileges, no socket is marked, and so none gets as far.
		if errors.Is(err, os.ErrPermission) {
			t.Skip(err)
		}
		if got := errors.Is(err, bound); got != on {
			t.Fatalf("with the TUN on %v, the socket is bound off it %v: %v", on, got, err)
		}
	}
}

func TestListenFamilyFollowsTheFirstDestination(t *testing.T) {
	for _, tt := range []struct{ network, destination, wantNetwork, wantDst string }{
		{"udp", "192.0.2.1:53", "udp4", "192.0.2.1:53"},
		{"udp", "[::ffff:192.0.2.1]:53", "udp4", "192.0.2.1:53"},
		{"udp", "[2001:db8::1]:53", "udp6", "[2001:db8::1]:53"},
		{"udp6", "[2001:db8::1]:53", "udp6", "[2001:db8::1]:53"},
		{"udp", "example.com:53", "udp4", ""},
		{"udp", "", "udp4", ""},
		{"udp6", "", "udp6", ""},
	} {
		network, dst := listenFamily(tt.network, tt.destination)
		if network != tt.wantNetwork || dst != tt.wantDst {
			t.Errorf("listenFamily(%q, %q) = %q, %q; want %q, %q", tt.network, tt.destination, network, dst, tt.wantNetwork, tt.wantDst)
		}
	}
}
