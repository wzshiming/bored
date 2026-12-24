package dial

import (
	"testing"
	"time"

	"github.com/wzshiming/socks5"
)

const udpTestWait = 5 * time.Second

// startSOCKS5Proxy serves SOCKS5 with UDP from this machine until the test ends and returns its address.
func startSOCKS5Proxy(t *testing.T) string {
	t.Helper()
	server, err := socks5.NewSimpleServer("socks5://127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return server.Address
}
