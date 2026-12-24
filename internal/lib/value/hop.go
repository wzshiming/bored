package value

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/wzshiming/bored/config"

	bridgeconfig "github.com/wzshiming/bridge/config"
)

// Nodes are hops as package bridge takes them.
func Nodes(hops []config.Hop) []bridgeconfig.Node {
	nodes := make([]bridgeconfig.Node, len(hops))
	for i, hop := range hops {
		nodes[i].LB = hop
	}
	return nodes
}

// IsURL tells whether an entry of a hop is a URL, which has a scheme, rather than the name of a server.
func IsURL(entry string) bool { return strings.Contains(entry, ":") }

// CheckHops checks hops, named field, see CheckHop.
func CheckHops(field string, hops []config.Hop, hasServer func(name string) bool) error {
	for i, hop := range hops {
		if err := CheckHop(hop, fmt.Sprintf("%s[%d]", field, i), hasServer); err != nil {
			return err
		}
	}
	return nil
}

// CheckHop checks that h, named field, has proxy URLs, each with a scheme, or names servers, which hasServer tells, none
// of them twice.
func CheckHop(h config.Hop, field string, hasServer func(name string) bool) error {
	if len(h) == 0 {
		return fmt.Errorf("%s has no proxy URL and names no server", field)
	}
	for i, entry := range h {
		switch {
		case strings.TrimSpace(entry) == "":
			return fmt.Errorf("%s has an empty proxy URL", field)
		case IsURL(entry):
			if parsed, err := url.Parse(entry); err != nil {
				return fmt.Errorf("%s: invalid proxy URL %q: %w (e.g. socks5://host:1080)", field, entry, err)
			} else if parsed.Scheme == "" {
				return fmt.Errorf("%s: proxy URL %q has no scheme (e.g. socks5://host:1080)", field, entry)
			}
		default:
			if !hasServer(entry) {
				return fmt.Errorf("%s: %q is neither a proxy URL (e.g. socks5://host:1080) nor one of servers", field, entry)
			}
		}
		if slices.Contains(h[:i], entry) {
			return fmt.Errorf("%s %q is listed twice", field, entry)
		}
	}
	return nil
}

// CheckServerName fails for a name a hop could not name a server by.
func CheckServerName(name string) error {
	switch {
	case name == "":
		return errors.New("is empty")
	case strings.ContainsFunc(name, unicode.IsSpace):
		return fmt.Errorf("%q must not contain whitespace", name)
	case strings.ContainsAny(name, ":/|"):
		return fmt.Errorf("%q must not contain \":\", \"/\" or \"|\"", name)
	}
	return nil
}
