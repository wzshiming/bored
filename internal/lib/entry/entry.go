// Package entry runs what takes connections in, a proxy, a forward, the TUN or the TPROXY capture, each by its name: it
// starts what is new, stops what is gone, has what runs take what changed of it or, when it cannot, starts it anew, starts a
// capture that failed again, and tells the state of each. What each of them is and how it is served is the business of what makes its
// Spec.
package entry

import "net"

// Kind is what an entry is.
type Kind string

// The kinds of the entries.
const (
	KindProxy   Kind = "proxy"
	KindForward Kind = "forward"
	KindTUN     Kind = "tun"
	KindTPROXY  Kind = "tproxy"
)

// Captures tells whether an entry of k is a capture, which listens nowhere.
func (k Kind) Captures() bool { return k == KindTUN || k == KindTPROXY }

// Status is what the runtime does: every proxy and forward that is enabled, and the TUN and the TPROXY capture.
type Status struct {
	Rules []RuleStatus `json:"rules"`
}

// RuleStatus is the state of one of them; Attempt counts the failures in a row to listen or to capture.
type RuleStatus struct {
	// Name is that of the proxy or the forward, or tun or tproxy.
	Name string `json:"name"`
	Kind Kind   `json:"kind"`
	// Address is where a proxy or a forward listens.
	Address string `json:"address,omitempty"`
	// Tun is the interface of the TUN while it is up.
	Tun string `json:"tun,omitempty"`
	// TProxy is the packet filter the TPROXY capture is by while it is up.
	TProxy string `json:"tproxy,omitempty"`
	// Target is that of a forward.
	Target string `json:"target,omitempty"`
	// Remote tells that a server listens for it rather than this machine.
	Remote  bool   `json:"remote,omitempty"`
	Running bool   `json:"running"`
	Attempt int    `json:"attempt,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Rule is the state of an entry, running or not, as a Set keeps it.
type Rule struct {
	// Name is that of the proxy or the forward, or tun or tproxy.
	Name string
	Kind Kind
	// Address is the bound address, or the configured one before the first bind.
	Address string
	// Tun is the interface of the TUN while it is up; TProxy the packet filter of the TPROXY capture while it is.
	Tun, TProxy string
	// Target is the one target of a forward.
	Target string
	// Remote tells that a server listens for it rather than this machine.
	Remote  bool
	Running bool
	Attempt int
	Err     error
}

// DisplayAddress is the bound address, or the configured one before the first bind, as this machine dials it unless a
// server listens on it.
func (r Rule) DisplayAddress() string {
	if r.Remote {
		return r.Address
	}
	return dialableAddress(r.Address)
}

// dialableAddress is address, a host:port to listen on, as this machine dials it: it replaces an unspecified
// host with loopback.
func dialableAddress(address string) string {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}
	if net.ParseIP(host).IsUnspecified() {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// StatusOf is the status that rules, those of a Set, add up to.
func StatusOf(rules []Rule) Status {
	status := Status{Rules: make([]RuleStatus, 0, len(rules))}
	for _, rule := range rules {
		state := RuleStatus{
			Name:    rule.Name,
			Kind:    rule.Kind,
			Address: rule.Address,
			Tun:     rule.Tun,
			TProxy:  rule.TProxy,
			Target:  rule.Target,
			Remote:  rule.Remote,
			Running: rule.Running,
			Attempt: rule.Attempt,
		}
		if rule.Err != nil {
			state.Error = rule.Err.Error()
		}
		status.Rules = append(status.Rules, state)
	}
	return status
}
