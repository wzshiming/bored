package dial

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/wzshiming/bored/internal/lib/await"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/bridge/chain"
	"github.com/wzshiming/netflow/addrport"
	"github.com/wzshiming/permuteproxy"
	"github.com/wzshiming/permuteproxy/protocols/socks5"
)

// The SOCKS5 of RFC 1928 and RFC 1929 a client speaks.
const (
	socks5Version     = 5
	socks5AuthVersion = 1
	socks5Connect     = 1
	socks5Associate   = 3
	socks5NoAuth      = 0
	socks5UserAuth    = 2
	socks5IPv4        = 1
	socks5Name        = 3
	socks5IPv6        = 4

	// socks5HandshakeTimeout bounds a handshake.
	socks5HandshakeTimeout = time.Minute
	// socks5MaxHeader is the most bytes before the payload of a datagram: RSV, FRAG and the longest address.
	socks5MaxHeader = 3 + 2 + 255 + 2
	// maxDatagram is the most bytes of a datagram.
	maxDatagram = 65535
)

// socks5Layers are the layers a SOCKS5 hop is built with in place of those of permuteproxy, by the scheme of those. The
// client of the library writes each field of its handshake on its own, a packet each, and reads and writes the
// datagrams of a UDP association through two buffers of 64 KiB the association holds.
var socks5Layers = map[string]string{"socks5": "bored.socks5", "socks5h": "bored.socks5h"}

func init() {
	for scheme, base := range map[string]func(permuteproxy.Options) (*permuteproxy.ClientFuncs, error){
		"socks5":  socks5.NewClient,
		"socks5h": socks5.NewClientH,
	} {
		permuteproxy.RegisterLayer(socks5Layers[scheme], permuteproxy.LayerSpec{
			Requires:    permuteproxy.Stream,
			Provides:    permuteproxy.Stream | permuteproxy.Packet,
			UsernameKey: socks5.KeyUsername,
			PasswordKey: socks5.KeyPassword,
			DefaultPort: "1080",
			Networks:    []string{"tcp", "udp"},
			NewClient: func(opts permuteproxy.Options) (*permuteproxy.ClientFuncs, error) {
				// BIND, and what a dial of UDP takes for its peer, stay those of the library.
				funcs, err := base(opts)
				if err != nil {
					return nil, err
				}
				c := newSOCKS5Client(scheme, opts)
				funcs.Dial, funcs.ListenPacket = c.dial, c.associate
				return funcs, nil
			},
		})
	}
}

// asSOCKS5 has uri, when a SOCKS5 proxy is its outermost layer, built with the layer of socks5Layers, and returns the
// client that speaks to it, nil for another proxy.
func asSOCKS5(uri permuteproxy.Chain) *socks5Client {
	if len(uri.Layers) == 0 {
		return nil
	}
	layer := &uri.Layers[0]
	scheme, ok := socks5Layers[layer.Scheme]
	if !ok {
		return nil
	}
	client := newSOCKS5Client(layer.Scheme, layer.Options)
	layer.Scheme = scheme
	return client
}

// newHop builds the client of the proxy URL address over previous, as chain.Hop does, but for a SOCKS5 proxy with the
// layer of socks5Layers. A previous that cannot bind datagram sockets leaves those of the client to the system. The hop
// closes once ctx ends.
func newHop(ctx context.Context, previous bridge.Dialer, address string) (bridge.Dialer, error) {
	uri, err := permuteproxy.ParseURI(address)
	if err != nil {
		return nil, err
	}
	client := asSOCKS5(uri)
	if client == nil {
		return chain.Hop(ctx, previous, address)
	}
	engine := permuteproxy.ClientEngine{Base: hopBase{previous}}
	if _, ok := previous.(bridge.ListenPacketConfig); ok {
		engine.Local = engine.Base
	}
	network, err := engine.Client(uri)
	if err != nil {
		return nil, err
	}
	if closer, ok := network.(io.Closer); ok {
		context.AfterFunc(ctx, func() { closer.Close() })
	}
	return socks5Network{Network: network, client: client}, nil
}

// hopBase is the dialer before a hop as the network the hop is reached over.
type hopBase struct{ bridge.Dialer }

func (b hopBase) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	listen, ok := b.Dialer.(bridge.ListenConfig)
	if !ok {
		return nil, fmt.Errorf("%T could not listen: %w", b.Dialer, permuteproxy.ErrUnsupported)
	}
	return listen.Listen(ctx, network, address)
}

func (b hopBase) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	listen, ok := b.Dialer.(bridge.ListenPacketConfig)
	if !ok {
		return nil, fmt.Errorf("%T could not listen packet: %w", b.Dialer, permuteproxy.ErrUnsupported)
	}
	return listen.ListenPacket(ctx, network, address)
}

// newSOCKS5Client is the client scheme, socks5 or socks5h, tells with the options of its layer.
func newSOCKS5Client(scheme string, opts permuteproxy.Options) *socks5Client {
	return &socks5Client{username: opts[socks5.KeyUsername], password: opts[socks5.KeyPassword], resolve: scheme == "socks5"}
}

// socks5Network is the network of a SOCKS5 hop. Its dial of UDP is an association as that of the library is, and tells
// when a datagram is there, see await.Reader.
type socks5Network struct {
	permuteproxy.Network
	client *socks5Client
}

func (n socks5Network) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "udp", "udp4", "udp6":
	default:
		return n.Network.DialContext(ctx, network, address)
	}
	peer, err := n.client.peer(ctx, address)
	if err != nil {
		return nil, err
	}
	// The socket faces the relay of the proxy, whatever the family of the target.
	packets, err := n.Network.ListenPacket(ctx, "udp", ":0")
	if err != nil {
		return nil, err
	}
	association, ok := packets.(*socks5Association)
	if !ok {
		packets.Close()
		return nil, fmt.Errorf("socks5: %T is not an association", packets)
	}
	return &socks5Conn{socks5Association: association, peer: peer}, nil
}

// socks5Conn is an association with a peer Write sends to; Read reads the datagrams of any.
type socks5Conn struct {
	*socks5Association
	peer net.Addr
}

func (c *socks5Conn) Read(p []byte) (int, error) {
	n, _, err := c.ReadFromAddrPort(p)
	return n, err
}

func (c *socks5Conn) Write(p []byte) (int, error) { return c.WriteTo(p, c.peer) }
func (c *socks5Conn) RemoteAddr() net.Addr        { return c.peer }

// socks5Client is the client of a SOCKS5 hop. It writes each message of the handshake at once.
type socks5Client struct {
	username, password string
	// resolve has the names of targets looked up here, as socks5 does and socks5h leaves to the proxy.
	resolve bool
}

func (c *socks5Client) dial(ctx context.Context, inner permuteproxy.Transport, _, address string) (net.Conn, error) {
	request, err := c.request(ctx, socks5Connect, address)
	if err != nil {
		return nil, err
	}
	conn, err := inner.Dial(ctx, permuteproxy.Stream)
	if err != nil {
		return nil, err
	}
	if _, err := c.handshake(ctx, conn, request); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// associate opens a UDP association, whose socket is bound through local at address.
func (c *socks5Client) associate(ctx context.Context, inner permuteproxy.Transport, local permuteproxy.Network, network, address string) (net.PacketConn, error) {
	request, err := c.request(ctx, socks5Associate, ":0")
	if err != nil {
		return nil, err
	}
	control, err := inner.Dial(ctx, permuteproxy.Stream)
	if err != nil {
		return nil, err
	}
	bound, err := c.handshake(ctx, control, request)
	if err != nil {
		control.Close()
		return nil, err
	}
	relay, err := netip.ParseAddrPort(bound)
	if err != nil {
		control.Close()
		return nil, fmt.Errorf("socks5: the proxy relays datagrams at %q, not an IP address", bound)
	}
	socket, err := local.ListenPacket(ctx, network, address)
	if err != nil {
		control.Close()
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		control.Close()
		socket.Close()
		return nil, err
	}
	a := &socks5Association{Reader: await.Of(socket), socket: socket, control: control, relay: addrport.Unmap(relay)}
	go a.watch()
	return a, nil
}

// peer is the address of the target a dial of UDP writes to, a name looked up here where the client does.
func (c *socks5Client) peer(ctx context.Context, address string) (net.Addr, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if host, err = c.lookup(ctx, host); err != nil {
		return nil, err
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("socks5: port %q is not a number from 0 to 65535", port)
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: int(number)}, nil
	}
	return socks5PeerName(address), nil
}

// lookup is host, looked up here, IPv4 first, where the client does and it is a name.
func (c *socks5Client) lookup(ctx context.Context, host string) (string, error) {
	if !c.resolve || host == "" || net.ParseIP(host) != nil {
		return host, nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		if ips, err = net.DefaultResolver.LookupIP(ctx, "ip", host); err != nil {
			return "", err
		}
	}
	return ips[0].String(), nil
}

// request is the request of command for address, its name looked up here where the client does.
func (c *socks5Client) request(ctx context.Context, command byte, address string) ([]byte, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if host, err = c.lookup(ctx, host); err != nil {
		return nil, err
	}
	return appendSOCKS5Address([]byte{socks5Version, command, 0}, host, port)
}

// appendSOCKS5Address appends host, an IP address or a name, and port to b.
func appendSOCKS5Address(b []byte, host, port string) ([]byte, error) {
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("socks5: port %q is not a number from 0 to 65535", port)
	}
	if host == "" {
		return appendSOCKS5AddrPort(b, netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(number))), nil
	}
	if ip, ok := netip.AddrFromSlice(net.ParseIP(host)); ok {
		return appendSOCKS5AddrPort(b, netip.AddrPortFrom(ip, uint16(number))), nil
	}
	if len(host) > 255 {
		return nil, fmt.Errorf("socks5: name of %d bytes is longer than 255", len(host))
	}
	b = append(append(b, socks5Name, byte(len(host))), host...)
	return binary.BigEndian.AppendUint16(b, uint16(number)), nil
}

func appendSOCKS5AddrPort(b []byte, addr netip.AddrPort) []byte {
	if ip := addr.Addr().Unmap(); ip.Is4() {
		ip4 := ip.As4()
		b = append(append(b, socks5IPv4), ip4[:]...)
	} else {
		ip16 := ip.As16()
		b = append(append(b, socks5IPv6), ip16[:]...)
	}
	return binary.BigEndian.AppendUint16(b, addr.Port())
}

// handshake authenticates on conn and sends request, and returns the address the proxy bound for it. It ends with ctx,
// and after socks5HandshakeTimeout, by closing conn: one through an ssh hop has no deadlines.
func (c *socks5Client) handshake(ctx context.Context, conn net.Conn, request []byte) (bound string, err error) {
	ctx, cancel := context.WithTimeout(ctx, socks5HandshakeTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	err = c.authenticate(conn)
	if err == nil {
		if _, err = conn.Write(request); err == nil {
			bound, err = readSOCKS5Reply(conn)
		}
	}
	if !stop() {
		return "", context.Cause(ctx)
	}
	return bound, err
}

// authenticate offers no authentication and, with a username, username and password, and does what the proxy picks.
func (c *socks5Client) authenticate(conn net.Conn) error {
	greeting := []byte{socks5Version, 1, socks5NoAuth}
	if c.username != "" {
		greeting = []byte{socks5Version, 2, socks5NoAuth, socks5UserAuth}
	}
	if _, err := conn.Write(greeting); err != nil {
		return err
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	switch {
	case reply[0] != socks5Version:
		return fmt.Errorf("unexpected protocol version %d", reply[0])
	case reply[1] == socks5NoAuth:
		return nil
	case reply[1] == 0xff:
		return errors.New("no acceptable authentication methods")
	case reply[1] != socks5UserAuth:
		return fmt.Errorf("authentication method not supported %d", reply[1])
	case c.username == "":
		return errors.New("need username/password")
	case len(c.username) > 255 || c.password == "" || len(c.password) > 255:
		return errors.New("invalid username/password")
	}
	auth := make([]byte, 0, 3+len(c.username)+len(c.password))
	auth = append(append(auth, socks5AuthVersion, byte(len(c.username))), c.username...)
	auth = append(append(auth, byte(len(c.password))), c.password...)
	if _, err := conn.Write(auth); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply[0] != socks5AuthVersion {
		return fmt.Errorf("invalid username/password version %d", reply[0])
	}
	if reply[1] != 0 {
		return fmt.Errorf("username/password authentication failed %d", reply[1])
	}
	return nil
}

// socks5Replies are the reply codes of RFC 1928.
var socks5Replies = [...]string{
	"succeeded", "general SOCKS server failure", "connection not allowed by ruleset", "network unreachable",
	"host unreachable", "connection refused", "TTL expired", "Command not supported", "address type not supported",
}

// readSOCKS5Reply reads the reply to a request, and no byte after it, and returns the address in it. A proxy that
// refuses may send the code alone.
func readSOCKS5Reply(conn net.Conn) (string, error) {
	var b [socks5MaxHeader]byte
	// The shortest reply that succeeded has 7 bytes, the first of the address among the first 5.
	const head = 5
	n, err := io.ReadAtLeast(conn, b[:head], 2)
	if err != nil {
		return "", err
	}
	if b[0] != socks5Version {
		return "", fmt.Errorf("unexpected protocol version %d", b[0])
	}
	if code := int(b[1]); code != 0 {
		text := "unknown code: " + strconv.Itoa(code)
		if code < len(socks5Replies) {
			text = socks5Replies[code]
		}
		return "", fmt.Errorf("unknown error %s", text)
	}
	if n < head {
		if _, err := io.ReadFull(conn, b[n:head]); err != nil {
			return "", err
		}
	}
	size, err := socks5AddressSize(b[3:head])
	if err != nil {
		return "", err
	}
	if _, err := io.ReadFull(conn, b[head:3+size]); err != nil {
		return "", err
	}
	addr, name, _, _ := parseSOCKS5Address(b[3 : 3+size])
	if name != "" {
		return net.JoinHostPort(name, strconv.Itoa(int(addr.Port()))), nil
	}
	return addr.String(), nil
}

// socks5AddressSize is how many bytes the address and port take that begin with the two bytes of b.
func socks5AddressSize(b []byte) (int, error) {
	switch b[0] {
	case socks5IPv4:
		return 1 + net.IPv4len + 2, nil
	case socks5IPv6:
		return 1 + net.IPv6len + 2, nil
	case socks5Name:
		return 2 + int(b[1]) + 2, nil
	}
	return 0, fmt.Errorf("unrecognized address type %d", b[0])
}

// parseSOCKS5Address parses the address and port b begins with, size bytes: an IP address, unmapped, or the port alone
// in addr with a name.
func parseSOCKS5Address(b []byte) (addr netip.AddrPort, name string, size int, ok bool) {
	if len(b) < 2 {
		return netip.AddrPort{}, "", 0, false
	}
	size, err := socks5AddressSize(b)
	if err != nil || len(b) < size {
		return netip.AddrPort{}, "", 0, false
	}
	port := binary.BigEndian.Uint16(b[size-2:])
	if b[0] == socks5Name {
		return netip.AddrPortFrom(netip.Addr{}, port), string(b[2 : size-2]), size, true
	}
	ip, _ := netip.AddrFromSlice(b[1 : size-2])
	return netip.AddrPortFrom(ip.Unmap(), port), "", size, true
}

// socks5Buffers are the buffers datagrams are assembled in, and read into where the reader's own is short.
var socks5Buffers = sync.Pool{New: func() any {
	b := make([]byte, 0, 2048)
	return &b
}}

// socks5Association is a UDP association: control keeps it open at the proxy, and socket carries its datagrams, each
// behind its address, to and from relay. It holds no buffer between two datagrams.
type socks5Association struct {
	await.Reader
	socket  net.PacketConn
	control net.Conn
	relay   netip.AddrPort
	once    sync.Once
	err     error
}

// watch closes the association once the proxy ends it.
func (a *socks5Association) watch() {
	var b [1]byte
	for {
		if _, err := a.control.Read(b[:]); err != nil {
			a.Close()
			return
		}
	}
}

func (a *socks5Association) Close() error {
	a.once.Do(func() { a.err = errors.Join(a.socket.Close(), a.control.Close()) })
	return a.err
}

// WriteTo sends p to addr, which may be a name for the proxy to look up.
func (a *socks5Association) WriteTo(p []byte, addr net.Addr) (int, error) {
	if udp, ok := addr.(*net.UDPAddr); ok && udp != nil {
		return a.WriteToAddrPort(p, udp.AddrPort())
	}
	if addr == nil {
		return 0, errors.New("socks5: no address to send the datagram to")
	}
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return 0, err
	}
	buffer := socks5Buffers.Get().(*[]byte)
	defer socks5Buffers.Put(buffer)
	header, err := appendSOCKS5Address(append((*buffer)[:0], 0, 0, 0), host, port)
	if err != nil {
		return 0, err
	}
	return a.send(buffer, header, p)
}

// WriteToAddrPort writes as WriteTo does, without a *net.UDPAddr for addr; see package addrport.
func (a *socks5Association) WriteToAddrPort(p []byte, addr netip.AddrPort) (int, error) {
	buffer := socks5Buffers.Get().(*[]byte)
	defer socks5Buffers.Put(buffer)
	return a.send(buffer, appendSOCKS5AddrPort(append((*buffer)[:0], 0, 0, 0), addr), p)
}

// send sends p behind header, which is in buffer, and leaves buffer as large as that took.
func (a *socks5Association) send(buffer *[]byte, header, p []byte) (int, error) {
	datagram := append(header, p...)
	*buffer = datagram[:0]
	if _, err := addrport.WriteTo(a.socket, datagram, a.relay); err != nil {
		return 0, err
	}
	return len(p), nil
}

// socks5PeerName is the address of a target or a source with a name in place of an IP address.
type socks5PeerName string

func (socks5PeerName) Network() string  { return "udp" }
func (n socks5PeerName) String() string { return string(n) }

func (a *socks5Association) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, name, err := a.receive(p)
	switch {
	case err != nil:
		return 0, nil, err
	case name != "":
		return n, socks5PeerName(net.JoinHostPort(name, strconv.Itoa(int(addr.Port())))), nil
	}
	return n, net.UDPAddrFromAddrPort(addr), nil
}

// ReadFromAddrPort reads as ReadFrom does, without a *net.UDPAddr for the source, none for a name; see package addrport.
func (a *socks5Association) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	n, addr, name, err := a.receive(p)
	if err != nil || name != "" {
		return n, netip.AddrPort{}, err
	}
	return n, addr, nil
}

// receive reads the payload of the next datagram into p, and its source, passing over those that are not from the relay,
// have no address or are fragments.
func (a *socks5Association) receive(p []byte) (n int, addr netip.AddrPort, name string, err error) {
	// Read into p itself, the header and all, when it holds any datagram: the relays read into such a buffer.
	into := p
	if len(p) < maxDatagram {
		buffer := socks5Buffers.Get().(*[]byte)
		defer socks5Buffers.Put(buffer)
		if want := min(len(p)+socks5MaxHeader, maxDatagram); cap(*buffer) < want {
			*buffer = make([]byte, 0, want)
		}
		into = (*buffer)[:cap(*buffer)]
	}
	for {
		size, source, err := addrport.ReadFrom(a.socket, into)
		if err != nil {
			return 0, netip.AddrPort{}, "", err
		}
		if addrport.Unmap(source) != a.relay || size < 3 || into[2] != 0 {
			continue
		}
		addr, name, header, ok := parseSOCKS5Address(into[3:size])
		if !ok {
			continue
		}
		return copy(p, into[3+header:size]), addr, name, nil
	}
}

func (a *socks5Association) LocalAddr() net.Addr                { return a.socket.LocalAddr() }
func (a *socks5Association) SetDeadline(t time.Time) error      { return a.socket.SetDeadline(t) }
func (a *socks5Association) SetReadDeadline(t time.Time) error  { return a.socket.SetReadDeadline(t) }
func (a *socks5Association) SetWriteDeadline(t time.Time) error { return a.socket.SetWriteDeadline(t) }
