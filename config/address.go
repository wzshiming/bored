package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

// Address is where something listens or a forward leads to: host:port, or virtual://NAME for the in-process channel
// NAME, by which an entry of the runtime reaches another without a port. The host is never left out: 127.0.0.1:8080
// is of this machine alone, and 0.0.0.0:8080 or [::]:8080 listen on every address of it. That of an Endpoint is a
// host:port, or unix://PATH for the unix socket PATH, which nothing else listens at or leads to.
type Address string

// UnixScheme starts an Address that is a unix socket.
const UnixScheme = "unix://"

// Unix is the path of the unix socket a is, empty for one that is none.
func (a Address) Unix() string {
	path, ok := strings.CutPrefix(string(a), UnixScheme)
	if !ok {
		return ""
	}
	return path
}

// VirtualScheme starts an Address that names an in-process channel.
const VirtualScheme = "virtual://"

// Virtual is the in-process channel a names, empty for a host:port.
func (a Address) Virtual() string {
	name, ok := strings.CutPrefix(string(a), VirtualScheme)
	if !ok {
		return ""
	}
	return name
}

// String is a as it is dialled or listened on; a itself when it is none.
func (a Address) String() string {
	if host, port, err := a.split(); err == nil && port != "" {
		return net.JoinHostPort(host, port)
	}
	return string(a)
}

// split is the host and the port of a, none for an in-process channel.
func (a Address) split() (host, port string, err error) {
	text := string(a)
	if name, ok := strings.CutPrefix(text, VirtualScheme); ok {
		if name == "" || strings.ContainsFunc(name, unicode.IsSpace) || strings.Contains(name, "/") {
			return "", "", fmt.Errorf("%q must name a channel after %s, without whitespace or \"/\"", text, VirtualScheme)
		}
		return "", "", nil
	}
	if strings.ContainsFunc(text, unicode.IsSpace) {
		return "", "", fmt.Errorf("%q must not contain whitespace", text)
	}
	if host, port, err = net.SplitHostPort(text); err != nil || host == "" {
		return "", "", fmt.Errorf("%q must be host:port or %sNAME", text, VirtualScheme)
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return "", "", fmt.Errorf("%q must have a port from 0 to 65535", text)
	}
	return host, strconv.FormatUint(number, 10), nil
}

// Check fails for an a that is neither a host:port nor an in-process channel.
func (a Address) Check() error {
	if a == "" {
		return errors.New("is not set")
	}
	_, _, err := a.split()
	return err
}

// AnyPort reports whether a leaves the port to the system.
func (a Address) AnyPort() bool {
	_, port, err := a.split()
	return err == nil && port == "0"
}

// Loopback reports whether only this machine reaches a.
func (a Address) Loopback() bool {
	if a.Unix() != "" {
		return true
	}
	host, _, err := a.split()
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}
