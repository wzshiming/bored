// The lsof parser is built on every platform, not just macOS, so that the
// tests cover it everywhere.

package sockowner

import (
	"bufio"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// lsofSocket is a socket from `lsof -F pctPn` output: a connected TCP socket, or a UDP socket
// bound to a port, connected or not.
type lsofSocket struct {
	network string
	local   netip.AddrPort
	process Process
}

func parseLsof(reader io.Reader) []lsofSocket {
	var sockets []lsofSocket
	var process Process
	var family, protocol string
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		switch line[0] {
		case 'p':
			pid, _ := strconv.Atoi(line[1:])
			process = Process{PID: pid}
		case 'c':
			process.Name = line[1:]
		case 'f':
			family, protocol = "", ""
		case 't':
			family = line[1:]
		case 'P':
			protocol = strings.ToLower(line[1:])
		case 'n':
			localText, remoteText, connected := strings.Cut(line[1:], "->")
			if process.PID <= 0 || !(protocol == "tcp" && connected || protocol == "udp") {
				continue
			}
			if port, wildcard := strings.CutPrefix(localText, "*:"); wildcard {
				switch family {
				case "IPv4":
					localText = "0.0.0.0:" + port
				case "IPv6":
					localText = "[::]:" + port
				}
			}
			local, err := netip.ParseAddrPort(localText)
			if err != nil {
				continue
			}
			if connected {
				if _, err := netip.ParseAddrPort(remoteText); err != nil {
					continue
				}
			}
			sockets = append(sockets, lsofSocket{
				network: protocol,
				local:   normalize(local),
				process: process,
			})
		}
	}
	return sockets
}

// lsofSelectors are the lsof -i selectors of the ports of sockets, such as -iTCP:443,8080 and -iUDP:53.
func lsofSelectors(sockets []Socket) []string {
	ports := map[string][]string{}
	for _, socket := range sockets {
		port := strconv.Itoa(int(socket.Addr.Port()))
		if network := strings.ToUpper(socket.Network); !slices.Contains(ports[network], port) {
			ports[network] = append(ports[network], port)
		}
	}
	var selectors []string
	for _, network := range []string{"TCP", "UDP"} {
		if len(ports[network]) != 0 {
			selectors = append(selectors, "-i"+network+":"+strings.Join(ports[network], ","))
		}
	}
	return selectors
}
