//go:build unix

package await

import (
	"net"
	"testing"
	"time"

	"github.com/wzshiming/netflow/addrport"
)

func TestAheadConnected(t *testing.T) {
	for _, network := range []string{"udp4", "udp"} {
		t.Run(network, func(t *testing.T) {
			_, peer := aheadPair(t)
			socket, err := net.ListenPacket(network, ":0")
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			ahead := Ahead(socket).(*aheadConn)
			to := peer.LocalAddr().(*net.UDPAddr).AddrPort()
			ahead.connect(to)
			if connected := ahead.peer.Load(); connected == nil || *connected != to {
				t.Fatalf("connected to %v, want %v", connected, to)
			}
			p := make([]byte, 16)
			peer.SetReadDeadline(time.Now().Add(5 * time.Second))
			ahead.SetReadDeadline(time.Now().Add(5 * time.Second))
			for _, wait := range []bool{true, false} {
				if _, err := addrport.WriteTo(ahead, []byte("ping"), to); err != nil {
					t.Fatal(err)
				}
				n, from, err := peer.ReadFromUDPAddrPort(p)
				if err != nil || string(p[:n]) != "ping" {
					t.Fatalf("the peer reads %q, %v", p[:n], err)
				}
				if _, err := peer.WriteToUDPAddrPort([]byte("pong"), from); err != nil {
					t.Fatal(err)
				}
				if wait {
					if err := ahead.WaitRead(); err != nil {
						t.Fatal(err)
					}
				}
				n, source, err := addrport.ReadFrom(ahead, p)
				if err != nil || string(p[:n]) != "pong" || addrport.Unmap(source) != to {
					t.Fatalf("read %q from %v, %v; want pong from %v", p[:n], source, err, to)
				}
			}
			// A peer that is gone refuses the datagrams, which no write and no read tells.
			peer.Close()
			for range 4 {
				if _, err := addrport.WriteTo(ahead, []byte("lost"), to); err != nil {
					t.Fatalf("write to a peer that is gone = %v", err)
				}
				time.Sleep(time.Millisecond)
			}
			for _, wait := range []bool{true, false} {
				ahead.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
				if wait {
					ahead.WaitRead()
				}
				if _, _, err := addrport.ReadFrom(ahead, p); err == nil || !err.(net.Error).Timeout() {
					t.Fatalf("read from a peer that is gone = %v, want a timeout", err)
				}
			}
		})
	}
}
