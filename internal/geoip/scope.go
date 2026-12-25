package geoip

import "net/netip"

// localSpaces are networks that are not routed on the internet beside those package netip tells: the carrier-grade
// NAT space of RFC 6598, and 255.0.0.0/8 with the limited broadcast 255.255.255.255.
var localSpaces = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("255.0.0.0/8")}

// namable reports whether reverse DNS may name addr: it does not name loopback, multicast and the like.
func namable(addr netip.Addr) bool {
	return Public(addr) || addr.IsPrivate() || localSpaces[0].Contains(addr)
}

// Public reports whether addr is routed on the internet, and so has a location; IPv4-mapped IPv6 addresses count as
// IPv4.
func Public(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, space := range localSpaces {
		if space.Contains(addr) {
			return false
		}
	}
	return true
}
