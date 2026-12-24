package capture

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/wzshiming/bored/internal/dns/fakeip"
	"github.com/wzshiming/bored/internal/dns/resolver"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/handler/dns"
	"golang.org/x/net/dns/dnsmessage"
)

// buildTimeout bounds how long the query of buildDNS is waited for, which nothing but this process answers.
const buildTimeout = time.Second

// buildDNS has handler build its Middleware, which it does with its first query: one the middleware of the fake addresses
// answers by itself, see fakeip.Building.
func buildDNS(handler *dns.Handler) {
	query, err := resolver.NewQuery(0, "build.invalid", dnsmessage.TypeTXT)
	if err != nil {
		return
	}
	client, served := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(buildTimeout))
	go handler.ServeFlow(fakeip.Building(context.Background()), pipeFlow{pipeConn{served}})
	if _, err := client.Write(dns.AppendFrame(nil, query)); err != nil {
		return
	}
	client.Read(make([]byte, 1))
}

// pipeFlow is a TCP flow whose client is in this process.
type pipeFlow struct{ conn pipeConn }

func (f pipeFlow) Network() string                     { return "tcp" }
func (f pipeFlow) Target() netip.AddrPort              { return netip.AddrPortFrom(netip.IPv4Unspecified(), 53) }
func (f pipeFlow) Client() netip.AddrPort              { return netip.AddrPortFrom(netip.IPv4Unspecified(), 0) }
func (f pipeFlow) Reject()                             { f.conn.Close() }
func (f pipeFlow) Drop()                               { f.conn.Close() }
func (f pipeFlow) RejectICMP(netflow.ICMPError)        { f.conn.Close() }
func (f pipeFlow) AcceptTCP() (netflow.TCPConn, error) { return f.conn, nil }

type pipeConn struct{ net.Conn }

func (c pipeConn) CloseWrite() error { return c.Close() }
func (c pipeConn) Reset() error      { return c.Close() }
