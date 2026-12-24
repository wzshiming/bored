//go:build e2e

package e2e

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"golang.org/x/sys/unix"
)

// ttSwitchNetwork tells the test that it runs in a network namespace of its own, for its routes to be its own.
const ttSwitchNetwork = "JUMPWAY_E2E_SWITCH_NETWORK"

// ttSwitchServer is an address both captures take by their default rules, which only the default route leads to.
const ttSwitchServer = "5.6.7.8"

// TestE2ETransparentSwitchKeepsConnections holds a TCP connection and a UDP session the runtime opened as one capture ran while others
// take its place and run beside it: both go on, though every capture takes their server, and so do those opened by then.
func TestE2ETransparentSwitchKeepsConnections(t *testing.T) {
	ttE2EGate(t)
	if os.Getenv("JUMPWAY_TPROXY_E2E") != "1" {
		t.Skip("changes packet filter rules as well; set JUMPWAY_TPROXY_E2E=1 to run")
	}
	if os.Getenv(ttSwitchNetwork) == "" {
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		command := exec.Command("unshare", "-n", self, "-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=4m")
		command.Env = append(os.Environ(), ttSwitchNetwork+"=1")
		out, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("in a network of its own: %v\n%s", err, out)
		}
		t.Logf("in a network of its own:\n%s", out)
		return
	}
	tcp, datagrams := ttFarEchoes(t)
	conf := captureConf("socks5://" + ttSwitchServer + ":1")
	// The UDP of the proxies as well is of sockets that escape the captures.
	conf.UDP.Mode = config.UDPModeDirect
	ttE2EVariant(t, conf)
	app := startApp(t, conf, 3*time.Minute)
	type held struct {
		name string
		conn net.Conn
	}
	var conns []held
	open := func(on captures) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		conn, err := app.direct.DialContext(ctx, "tcp", tcp.String())
		if err != nil {
			t.Fatalf("captures %s: %v", on, err)
		}
		t.Cleanup(func() { conn.Close() })
		conns = append(conns, held{"tcp of " + on.String(), conn}, held{"udp of " + on.String(), ttAssociated(t, app.address(t, ttDirect), datagrams)})
	}
	echo := func(on captures) {
		for i, held := range conns {
			sent := fmt.Sprintf("%d under %s", i, on)
			got := make([]byte, len(sent))
			// A datagram may be lost as the routes change.
			for try := 0; ; try++ {
				held.conn.SetDeadline(time.Now().Add(3 * time.Second))
				_, err := io.WriteString(held.conn, sent)
				if err == nil {
					_, err = io.ReadFull(held.conn, got)
				}
				if err == nil && string(got) == sent {
					break
				}
				if strings.HasPrefix(held.name, "tcp") || try == 2 {
					t.Fatalf("captures %s: the %s echoed %q, %v; want %q", on, held.name, got, err, sent)
				}
			}
		}
	}
	tun, tproxy, both := captures{tun: true}, captures{tproxy: true}, captures{tun: true, tproxy: true}
	for _, on := range []captures{tun, tproxy, both, tproxy, tun, both, tun, {}} {
		app.capture(t, on)
		echo(on)
		open(on)
		echo(on)
	}
}

// ttAssociation is a UDP session of a SOCKS5 proxy, with one destination.
type ttAssociation struct {
	*net.UDPConn
	header []byte
}

func ttAssociated(t *testing.T, proxy string, to net.Addr) net.Conn {
	t.Helper()
	control, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { control.Close() })
	control.SetDeadline(time.Now().Add(10 * time.Second))
	// No authentication, then UDP ASSOCIATE from any address: the replies are the method, and the IPv4 of the relay.
	reply := make([]byte, 12)
	if _, err := control.Write([]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(control, reply); err != nil || reply[3] != 0 || reply[5] != 1 {
		t.Fatalf("UDP ASSOCIATE: %v, %v", reply, err)
	}
	address := func(ip []byte, port uint16) *net.UDPAddr { return &net.UDPAddr{IP: ip, Port: int(port)} }
	conn, err := net.DialUDP("udp4", nil, address(reply[6:10], binary.BigEndian.Uint16(reply[10:])))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	far := to.(*net.UDPAddr)
	return &ttAssociation{conn, binary.BigEndian.AppendUint16(append([]byte{0, 0, 0, 1}, far.IP.To4()...), uint16(far.Port))}
}

func (a *ttAssociation) Write(p []byte) (int, error) {
	_, err := a.UDPConn.Write(append(slices.Clone(a.header), p...))
	return len(p), err
}

func (a *ttAssociation) Read(p []byte) (int, error) {
	buf := make([]byte, 2048)
	n, err := a.UDPConn.Read(buf)
	return copy(p, buf[min(len(a.header), n):n]), err
}

// ttFarEchoes makes the default route of this network lead to another one, that has ttSwitchServer, until the test ends, and
// returns the TCP and the UDP echo there.
func ttFarEchoes(t *testing.T) (tcp, udp net.Addr) {
	t.Helper()
	far := exec.Command("unshare", "-n", "sleep", "300")
	if err := far.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { far.Process.Kill(); far.Wait() })
	pid := strconv.Itoa(far.Process.Pid)
	run := func(line string) error {
		args := strings.Fields(line)
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %w: %s", line, err, out)
		}
		return nil
	}
	// It has a network of its own only a moment after it started.
	own, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if network, err := os.Readlink("/proc/" + pid + "/ns/net"); err == nil && network != own {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no other network")
		}
	}
	for _, line := range []string{
		"ip link set lo up",
		"ip link add near0 type veth peer name far0 netns " + pid,
		"ip addr add 192.0.2.1/30 dev near0",
		"ip link set near0 up",
		"nsenter -t " + pid + " -n ip addr add 192.0.2.2/30 dev far0",
		"nsenter -t " + pid + " -n ip link set lo up",
		"nsenter -t " + pid + " -n ip link set far0 up",
		"nsenter -t " + pid + " -n ip addr add " + ttSwitchServer + "/32 dev lo",
		"ip route add default via 192.0.2.2",
	} {
		if err := run(line); err != nil {
			t.Fatal(err)
		}
	}
	type opened struct {
		listener net.Listener
		packets  net.PacketConn
		err      error
	}
	done := make(chan opened)
	go func() {
		// The thread is of the other network from then on, and ends with the goroutine.
		runtime.LockOSThread()
		var o opened
		defer func() { done <- o }()
		network, err := os.Open("/proc/" + pid + "/ns/net")
		if err != nil {
			o.err = err
			return
		}
		defer network.Close()
		if o.err = unix.Setns(int(network.Fd()), unix.CLONE_NEWNET); o.err != nil {
			return
		}
		if o.listener, o.err = net.Listen("tcp4", ttSwitchServer+":0"); o.err == nil {
			o.packets, o.err = net.ListenPacket("udp4", ttSwitchServer+":0")
		}
	}()
	o := <-done
	if o.err != nil {
		t.Fatal(o.err)
	}
	t.Cleanup(func() { o.listener.Close(); o.packets.Close() })
	go func() {
		for {
			conn, err := o.listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := o.packets.ReadFrom(buf)
			if err != nil {
				return
			}
			o.packets.WriteTo(buf[:n], from)
		}
	}()
	return o.listener.Addr(), o.packets.LocalAddr()
}
