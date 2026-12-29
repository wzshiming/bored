//go:build e2e && (darwin || linux || windows)

package e2e

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"

	"github.com/wzshiming/bored/config"

	neturl "net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ttE2EWebRTCMapped is the address the proxy of the way answers every STUN request with: a server-reflexive candidate of
// another address got its answer from a STUN server reached past the way, and tells the machine's own public address.
var ttE2EWebRTCMapped = netip.MustParseAddr("192.0.2.77")

// ttE2EWebRTCMapped6 is the address the proxy of the way answers every STUN request to an IPv6 server with.
var ttE2EWebRTCMapped6 = netip.MustParseAddr("2001:db8::77")

// ttE2EWebRTCSTUNName is the public STUN server the page gathers with.
const ttE2EWebRTCSTUNName = "stun.l.google.com:19302"

// ttE2EWebRTCSTUN6 is an IPv6 address of the public STUN server, which the page gathers with as well: named by its
// address, as fake IP answers names with IPv4 addresses.
const ttE2EWebRTCSTUN6 = "[2001:4860:4864:5:8000::1]:19302"

// ttE2EWebRTCVariant is the captures the page gathers under, with fake IP or without.
type ttE2EWebRTCVariant struct {
	name   string
	on     captures
	fakeIP bool
}

// ttE2EWebRTCVariants are each capture alone and both, without fake IP and with it.
func ttE2EWebRTCVariants() []ttE2EWebRTCVariant {
	var variants []ttE2EWebRTCVariant
	for _, fakeIP := range []bool{false, true} {
		for _, on := range ttCaptures {
			name := on.String()
			if fakeIP {
				name += " with fake_ip"
			}
			variants = append(variants, ttE2EWebRTCVariant{name: name, on: on, fakeIP: fakeIP})
		}
	}
	return variants
}

// ttE2EWebRTCPage gathers the ICE candidates of a peer connection with the STUN servers of its query, after taking the
// microphone first when the query asks for media, and posts them to /result.
const ttE2EWebRTCPage = `<!doctype html>
<script>
(async () => {
  const query = new URLSearchParams(location.search);
  const candidates = [];
  let done = false;
  const post = (error) => {
    if (done) return;
    done = true;
    fetch('/result', {method: 'POST', body: JSON.stringify({candidates, error: String(error || '')})});
  };
  setTimeout(() => post('timeout'), 20000);
  try {
    const pc = new RTCPeerConnection({iceServers: [{urls: query.getAll('stun').map((server) => 'stun:' + server)}]});
    if (query.get('media') === '1') {
      const stream = await navigator.mediaDevices.getUserMedia({audio: true});
      stream.getTracks().forEach((track) => pc.addTrack(track, stream));
    }
    pc.createDataChannel('leak');
    pc.onicecandidate = (event) => {
      if (event.candidate) candidates.push(event.candidate.candidate);
      else post('');
    };
    await pc.setLocalDescription(await pc.createOffer());
  } catch (error) {
    post(error);
  }
})();
</script>`

// TestE2ETransparentWebRTC opens a page in a real Chrome under each capture alone and both, and gathers the
// ICE candidates of a peer connection with a public STUN server, as the WebRTC leak tests of the web do. The proxy of
// the way answers STUN itself, with ttE2EWebRTCMapped: every server-reflexive candidate must carry it. One of another
// address came from the STUN server reached past the way, and shows the machine's public address. It gathers once as
// Chrome does by default, and once with the microphone taken, which has Chrome gather on every interface, binding a
// socket to the address of each, as it does in a call. Each run gathers once more with fake IP on, the page naming
// the STUN server by its name, which Chrome resolves through the capture to a fake address. The TUN alone leaves those sockets on their interfaces, so it
// gathers by default alone.
func TestE2ETransparentWebRTC(t *testing.T) {
	ttE2EGate(t)
	if os.Getenv("BORED_TPROXY_E2E") != "1" {
		t.Skip("changes the host's packet filter rules as well; set BORED_TPROXY_E2E=1 to run")
	}
	chrome := ttE2EChrome(t)

	// Resolved before any capture runs, so its address is the real one: a request that leaks gets a real answer.
	// The capture of a test run just before may still be leaving the host, whose resolver answers nothing meanwhile
	// (Windows, after its TUN adapter goes), so the name is asked again for a while before the test gives up.
	stun, err := ttE2EResolveSTUN(t, 20*time.Second)
	if err != nil {
		t.Fatalf("resolve the STUN server: %v", err)
	}
	stunAddr, _ := netip.AddrFromSlice(stun.IP.To4())
	// Read before any capture adds its routes: with an IPv6 route of its own, the machine has IPv6 to leak, and the
	// page must get an answer through the way from the IPv6 STUN server as well.
	routed6 := ttE2EHasRoute("udp6", ttE2EUDPTarget6)
	t.Logf("Chrome %s, STUN servers %s and %s; IPv6 route %v", chrome, stun, ttE2EWebRTCSTUN6, routed6)
	page := ttE2EServeWebRTCPage(t)

	for _, variant := range ttE2EWebRTCVariants() {
		on, fakeIP := variant.on, variant.fakeIP
		t.Run(variant.name, func(t *testing.T) {
			// With fake IP, Chrome resolves the STUN server's name through the capture, which answers a fake address,
			// and the proxy of the way is asked for the name itself.
			server := stun.String()
			if fakeIP {
				server = ttE2EWebRTCSTUNName
			}
			servers := []string{server, ttE2EWebRTCSTUN6}
			forward := ttStartE2EDNSDialer(t)
			proxy := ttStartE2ESOCKS5(t, forward)
			proxy.mu.Lock()
			proxy.answer = func(destination string, payload []byte) []byte {
				// Whatever address it goes to: with fake IP, the relay asks the DNS of the config for the real one of
				// the fake address.
				if host, port, _ := net.SplitHostPort(destination); port == strconv.Itoa(stun.Port) {
					if addr, err := netip.ParseAddr(host); err == nil && addr.Unmap().Is6() {
						return ttE2ESTUNAnswer(payload, ttE2EWebRTCMapped6)
					}
					return ttE2ESTUNAnswer(payload, ttE2EWebRTCMapped)
				}
				if _, port, _ := net.SplitHostPort(destination); port == "53" {
					return ttE2EDNSAnswer(payload)
				}
				return nil
			}
			proxy.mu.Unlock()
			conf := captureConf("socks5://" + proxy.addr)
			conf.DNS.FakeIP.Enabled = fakeIP
			if fakeIP {
				// The real address of a fake one is looked up from this machine, here on a server of the test's that
				// answers the STUN server's real address, so that a request let through to it gets the public one
				// back: the resolver of the system may be one the rules let through, and refuse TCP.
				real := ttStartE2EDNSServer(t, func(query []byte) []byte { return ttE2EDNSAnswerWith(query, stunAddr) })
				conf.DNS.Default = ttEntry
				conf.DNS.Resolvers = []config.Resolver{{Name: ttEntry, Servers: []string{"tcp://" + real}, Direct: true}}
			}
			ttE2EVariant(t, conf)

			// Registered after the proxy, so the app and its captures stop before the proxy closes.
			app := startApp(t, conf, 4*time.Minute)
			forward.app.Store(app)
			t.Cleanup(func() {
				if t.Failed() {
					t.Logf("on failure, proxy saw %s", proxy.summary())
					ttE2ELogRoutes(t)
					ttE2ELogPacketFilter(t, stun.IP.String())
				}
			})

			app.capture(t, on)

			for _, media := range []bool{false, true} {
				name := "default"
				if media {
					name = "with the microphone"
				}
				t.Run(name, func(t *testing.T) {
					if media && !on.tproxy {
						t.Skip("the TUN alone takes what routing sends it: the socket Chrome binds to the address of another interface leaves through that interface; the packet filter of TPROXY takes it")
					}
					candidates := ttE2EGatherWebRTC(t, chrome, page, servers, media)
					srflx4, srflx6 := 0, 0
					for _, candidate := range candidates {
						fields := strings.Fields(candidate)
						if len(fields) < 8 || fields[7] != "srflx" {
							continue
						}
						switch addr, _ := netip.ParseAddr(fields[4]); addr {
						case ttE2EWebRTCMapped:
							srflx4++
						case ttE2EWebRTCMapped6:
							srflx6++
						default:
							t.Errorf("leak: server-reflexive candidate %q came from the STUN server past the way", candidate)
						}
					}
					if srflx4 == 0 {
						t.Errorf("no IPv4 server-reflexive candidate: no STUN answer came through the way; proxy saw %s", proxy.summary())
					}
					// An IPv6 request past the way may find no server to answer: the answer through the way must come.
					if routed6 && srflx6 == 0 {
						t.Errorf("no IPv6 server-reflexive candidate: no STUN answer of the IPv6 server came through the way; proxy saw %s", proxy.summary())
					}
				})
			}

			app.capture(t, captures{})
		})
	}
}

// ttE2EChrome is the Chrome the test drives: BORED_E2E_CHROME, or the one installed where the system puts it.
func ttE2EChrome(t *testing.T) string {
	t.Helper()
	candidates := []string{os.Getenv("BORED_E2E_CHROME")}
	switch runtime.GOOS {
	case "darwin":
		candidates = append(candidates, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium")
	case "windows":
		for _, dir := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LocalAppData")} {
			if dir != "" {
				candidates = append(candidates, filepath.Join(dir, "Google", "Chrome", "Application", "chrome.exe"))
			}
		}
	default:
		for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser"} {
			if path, err := exec.LookPath(name); err == nil {
				candidates = append(candidates, path)
			}
		}
	}
	for _, path := range candidates {
		if path == "" {
			continue
		}
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path
		}
	}
	t.Skip("no Chrome; set BORED_E2E_CHROME to one")
	return ""
}

// ttE2EWebRTCResult is what the page posts.
type ttE2EWebRTCResult struct {
	Candidates []string `json:"candidates"`
	Error      string   `json:"error"`
}

// ttE2EWebRTCServer serves the page on loopback, which neither capture takes, and hands on what it posts.
type ttE2EWebRTCServer struct {
	addr    string
	results chan ttE2EWebRTCResult
}

func ttE2EServeWebRTCPage(t *testing.T) *ttE2EWebRTCServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &ttE2EWebRTCServer{addr: ln.Addr().String(), results: make(chan ttE2EWebRTCResult, 4)}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, ttE2EWebRTCPage)
	})
	mux.HandleFunc("/result", func(w http.ResponseWriter, r *http.Request) {
		var result ttE2EWebRTCResult
		if err := json.NewDecoder(r.Body).Decode(&result); err != nil {
			result.Error = "decode: " + err.Error()
		}
		select {
		case server.results <- result:
		default:
		}
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return server
}

// ttE2EGatherWebRTC runs Chrome on the page with the STUN servers stun, taking a fake microphone when media is set, and returns the
// candidates it gathered.
func ttE2EGatherWebRTC(t *testing.T, chrome string, page *ttE2EWebRTCServer, stun []string, media bool) []string {
	t.Helper()
	for len(page.results) > 0 {
		<-page.results
	}
	// Not t.TempDir: a child of Chrome may hold a file of it a moment after Chrome is gone, which would fail its removal.
	profile, err := os.MkdirTemp("", "bored-e2e-chrome-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(profile)
	query := neturl.Values{"stun": stun}
	url := fmt.Sprintf("http://%s/?%s", page.addr, query.Encode())
	args := []string{
		"--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
		"--disable-background-networking", "--disable-component-update", "--disable-sync",
		// Windows has Chrome look for a proxy by itself (WPAD) before it loads even a page of loopback: the proxy of the
		// way answers the name wpad with an address nothing serves, and each try to connect to it takes 21s to fail.
		"--no-proxy-server",
		// The host candidates show the addresses Chrome binds rather than mDNS names, for the log.
		"--disable-features=WebRtcHideLocalIpsWithMdns",
		"--user-data-dir=" + profile,
	}
	if media {
		url += "&media=1"
		args = append(args, "--use-fake-ui-for-media-stream", "--use-fake-device-for-media-stream")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, chrome, append(args, url)...)
	output := &strings.Builder{}
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", chrome, err)
	}
	exited := make(chan struct{})
	go func() {
		cmd.Wait()
		close(exited)
	}()
	defer func() {
		cancel()
		<-exited
	}()
	select {
	case result := <-page.results:
		t.Logf("candidates (error %q):\n%s", result.Error, strings.Join(result.Candidates, "\n"))
		// A gathering that never ends, its last STUN request unanswered, ends by the timeout: the candidates decide.
		if result.Error != "" && result.Error != "timeout" {
			t.Errorf("the page: %s", result.Error)
		}
		return result.Candidates
	case <-exited:
		t.Fatalf("Chrome exited before the page posted its candidates:\n%s", output)
	case <-time.After(60 * time.Second):
		t.Fatalf("the page posted no candidates in 60s; Chrome said:\n%s", output)
	}
	return nil
}

// ttE2ESTUNAnswer answers a STUN binding request with mapped as its mapped address; nil when it is none.
func ttE2ESTUNAnswer(request []byte, mapped netip.Addr) []byte {
	const magic = 0x2112A442
	if len(request) < 20 || binary.BigEndian.Uint16(request[0:2]) != 0x0001 || binary.BigEndian.Uint32(request[4:8]) != magic {
		return nil
	}
	// XOR-MAPPED-ADDRESS: the port XORed with the magic cookie's top half, the address with the cookie and, for IPv6,
	// the transaction ID after it.
	address := mapped.AsSlice()
	family := byte(0x01)
	if mapped.Is6() {
		family = 0x02
	}
	attr := make([]byte, 8+len(address))
	binary.BigEndian.PutUint16(attr[0:2], 0x0020)
	binary.BigEndian.PutUint16(attr[2:4], uint16(4+len(address)))
	attr[5] = family
	binary.BigEndian.PutUint16(attr[6:8], 50000^uint16(magic>>16))
	for i, b := range address {
		attr[8+i] = b ^ request[4+i] // the cookie is bytes 4 to 8 of the header, the transaction ID 8 to 20
	}
	answer := make([]byte, 20, 20+len(attr))
	binary.BigEndian.PutUint16(answer[0:2], 0x0101)
	binary.BigEndian.PutUint16(answer[2:4], uint16(len(attr)))
	copy(answer[4:20], request[4:20])
	return append(answer, attr...)
}

// ttE2EResolveSTUN resolves the STUN server's name, asking again until it answers or within has passed.
func ttE2EResolveSTUN(t *testing.T, within time.Duration) (*net.UDPAddr, error) {
	deadline := time.Now().Add(within)
	for {
		stun, err := net.ResolveUDPAddr("udp4", ttE2EWebRTCSTUNName)
		if err == nil || time.Now().After(deadline) {
			return stun, err
		}
		t.Logf("resolve the STUN server: %v; asking again", err)
		time.Sleep(time.Second)
	}
}
