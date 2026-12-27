// Package ip is the section ip of the configuration: the IP families the traffic TUN and TPROXY capture uses. The other
// sections check what they name of a family by it.
package ip

import (
	"github.com/wzshiming/bored/config"
)

// Check checks c, named field: one family is left.
func Check(c config.IP, field string) error {
	if !c.IPv4.IsEnabled() && !c.IPv6.IsEnabled() {
		return config.Errorf("%s and %s cannot both be false: no address would be left", config.Term(field+".ipv4.enabled"), config.Term(field+".ipv6.enabled"))
	}
	return nil
}

// Family is an IP family, IPv4 or IPv6, as ip names it.
type Family struct {
	// Name is IPv4 or IPv6.
	Name string
	// Setting is the ip setting that leaves the family out.
	Setting string
	// PeerBits is the longest prefix whose subnet holds a usable address besides the TUN's own.
	PeerBits int
}

// The IP families.
var (
	IPv4 = Family{Name: "IPv4", Setting: "ip.ipv4", PeerBits: 30}
	IPv6 = Family{Name: "IPv6", Setting: "ip.ipv6", PeerBits: 126}
)

// FamilyOf is IPv4 when is4 is set, IPv6 otherwise.
func FamilyOf(is4 bool) Family {
	if is4 {
		return IPv4
	}
	return IPv6
}

// LeavesOut reports whether c leaves out family.
func LeavesOut(c config.IP, family Family) bool {
	if family == IPv4 {
		return !c.IPv4.IsEnabled()
	}
	return !c.IPv6.IsEnabled()
}
