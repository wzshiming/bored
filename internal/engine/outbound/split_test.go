package outbound

import (
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/netflow"
	systproxy "github.com/wzshiming/tproxy"
)

// listenerTo is the PacketListenerTo of a fake TPROXY capture: it says the destination each socket was opened for.
type listenerTo struct {
	mu         sync.Mutex
	listened   int
	listenedTo []string
}

func (l *listenerTo) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	l.mu.Lock()
	l.listened++
	l.mu.Unlock()
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, network, address)
}

func (l *listenerTo) ListenPacketTo(ctx context.Context, network, address, destination string) (net.PacketConn, error) {
	l.mu.Lock()
	l.listenedTo = append(l.listenedTo, network+" to "+destination)
	l.mu.Unlock()
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, network, "127.0.0.1:0")
}

// directListener counts the sockets of direct UDP.
type directListener struct {
	mu       sync.Mutex
	listened int
}

func (l *directListener) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	l.mu.Lock()
	l.listened++
	l.mu.Unlock()
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, "udp4", "127.0.0.1:0")
}

func echoes(t *testing.T, conn net.PacketConn, to net.Addr) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.WriteTo([]byte("udp"), to); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	n, from, err := conn.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "udp" || from.String() != to.String() {
		t.Fatalf("echo = %q from %v, %v; want udp from %s", buf[:n], from, err, to)
	}
}

func TestSplitEscapeOpensEachUDPSessionForItsFirstDestination(t *testing.T) {
	echo := testutil.UDPEcho(t)
	helper, direct := &listenerTo{}, &directListener{}
	tp := &capture.DirectTProxy{
		Open: func(context.Context, systproxy.Config) (*systproxy.Capture, error) {
			return &systproxy.Capture{Backend: "fake"}, nil
		},
		Serve: func(ctx context.Context, _ *systproxy.Capture, _ netflow.Handler, _ systproxy.Options) error {
			<-ctx.Done()
			return ctx.Err()
		},
		PacketListener: helper,
	}
	split := splitEscape{escape: tp.Escape(), dialer: &net.Dialer{}, packet: direct, sockets: &Sockets{}}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	running, err := tp.Start(ctx, capture.TProxyOptions{})
	if err != nil {
		t.Fatal(err)
	}

	session, err := split.ListenPacket(context.Background(), "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if local := session.LocalAddr().String(); local != (&net.UDPAddr{}).String() {
		t.Errorf("LocalAddr before the first datagram = %s, want the zero address", local)
	}
	// A read before the first datagram keeps its deadline.
	session.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, _, err := session.ReadFrom(make([]byte, 16)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ReadFrom before the first datagram = %v, want the deadline exceeded", err)
	}
	echoes(t, session, echo)
	echoes(t, session, echo)
	helper.mu.Lock()
	listenedTo, listened := slices.Clone(helper.listenedTo), helper.listened
	helper.mu.Unlock()
	if want := []string{"udp to " + echo.String()}; !slices.Equal(listenedTo, want) || listened != 0 {
		t.Fatalf("the capture listened %d times and for %q, want once for %q", listened, listenedTo, want)
	}

	// Once the capture stopped, a session opens direct.
	stop()
	if err := running.Wait(); err != context.Canceled {
		t.Fatalf("the capture stopped with %v, want %v", err, context.Canceled)
	}
	later, err := split.ListenPacket(context.Background(), "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer later.Close()
	echoes(t, later, echo)
	direct.mu.Lock()
	defer direct.mu.Unlock()
	if direct.listened != 1 {
		t.Fatalf("direct UDP listened %d times once the capture stopped, want 1", direct.listened)
	}
}
