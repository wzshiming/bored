package listen

import (
	"io"
	"net"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/virtual"
	"github.com/wzshiming/bridge/chain"
)

// A listener opens where it did before once the one before is closed, on this machine or on a channel.
func TestNewOpensAgainAndAgain(t *testing.T) {
	var channels virtual.Network
	for _, address := range []config.Address{"127.0.0.1:0", "virtual://x"} {
		open, err := New(t.Context(), Options{Address: address, Virtual: &channels, Base: chain.Local})
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			listener, err := open(t.Context())
			if err != nil {
				t.Fatalf("%s: %v", address, err)
			}
			go func() {
				if conn, err := listener.Accept(); err == nil {
					conn.Write([]byte("ok"))
					conn.Close()
				}
			}()
			var conn net.Conn
			if channel := address.Virtual(); channel != "" {
				conn, err = channels.Dial(t.Context(), channel)
			} else {
				conn, err = net.Dial("tcp", listener.Addr().String())
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(conn)
			if err != nil || string(got) != "ok" {
				t.Errorf("%s: read %q, %v, want ok", address, got, err)
			}
			conn.Close()
			listener.Close()
		}
	}
}

// The hops listen in place of this machine: those that cannot are refused.
func TestNewListensByTheHops(t *testing.T) {
	if _, err := New(t.Context(), Options{Address: "127.0.0.1:1080", Hops: []config.Hop{{"socks5://127.0.0.1:1"}}, Base: chain.Local}); err == nil {
		t.Error("a SOCKS hop listens")
	}
}
