package listen

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/wzshiming/bored/internal/lib/dial"
)

// Serve waits defaultListenBackoff before relistening after a failure, doubling the wait up to maxListenBackoff for
// each consecutive one.
const (
	defaultListenBackoff = 100 * time.Millisecond
	maxListenBackoff     = 30 * time.Second
)

// Event reports a listen address or failure, with consecutive failures and the wait before retrying.
type Event struct {
	Addr    net.Addr
	Err     error
	Attempt int
	Backoff time.Duration
}

// Serve listens, serves, and relistens until cancellation, returning ctx.Err(); report may be nil.
func Serve(ctx context.Context, listen func(ctx context.Context) (net.Listener, error), serve func(ctx context.Context, listener net.Listener) error, report func(Event)) error {
	return serveWithBackoff(ctx, listen, serve, report, defaultListenBackoff, maxListenBackoff)
}

func serveWithBackoff(ctx context.Context, listen func(ctx context.Context) (net.Listener, error), serve func(ctx context.Context, listener net.Listener) error, report func(Event), initial, maximum time.Duration) error {
	backoff := initial
	attempt := 0
	for ctx.Err() == nil {
		listener, err := listen(ctx)
		if err == nil && listener == nil {
			err = errors.New("listen returned no listener")
		}
		if err == nil {
			backoff = initial
			attempt = 0
			if report != nil {
				report(Event{Addr: listener.Addr()})
			}
			stop := context.AfterFunc(ctx, func() { listener.Close() })
			err = serve(ctx, listener)
			stop()
			listener.Close()
			if err == nil {
				err = errors.New("listener closed")
			}
		} else if listener != nil {
			listener.Close()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		attempt++
		if report != nil {
			report(Event{Err: err, Attempt: attempt, Backoff: backoff})
		}
		if err := dial.Sleep(ctx, backoff); err != nil {
			return err
		}
		backoff = min(backoff*2, maximum)
	}
	return ctx.Err()
}

// ServeConns is Serve with each connection served by serve, on a goroutine of its own, until it returns. wrap, unless nil,
// wraps each listener.
func ServeConns(ctx context.Context, listen func(ctx context.Context) (net.Listener, error), wrap func(net.Listener) net.Listener, serve func(net.Conn), report func(Event)) error {
	return Serve(ctx, listen, func(_ context.Context, listener net.Listener) error {
		if wrap != nil {
			listener = wrap(listener)
		}
		return Accept(listener, serve)
	}, report)
}

// Accept serves each connection of listener with serve, on a goroutine of its own, until listener fails.
func Accept(listener net.Listener, serve func(net.Conn)) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go serve(conn)
	}
}
