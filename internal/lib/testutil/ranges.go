package testutil

import (
	"net/netip"
	"slices"

	"github.com/wzshiming/netflow/netset"
)

// HoldsRanges reports whether contains holds for the first and the last address of each of ranges, and neither for those
// right beside them nor for the first of the others that are none of ranges.
func HoldsRanges(contains func(netip.Addr) bool, ranges, others []netip.Prefix) bool {
	within := netset.PrefixesOf(ranges...)
	for _, network := range slices.Concat(ranges, others) {
		first := network.Masked().Addr()
		bytes := first.AsSlice()
		for bit := network.Bits(); bit < len(bytes)*8; bit++ {
			bytes[bit/8] |= 0x80 >> (bit % 8)
		}
		last, _ := netip.AddrFromSlice(bytes)
		for _, addr := range []netip.Addr{first.Prev(), first, last, last.Next()} {
			if addr.IsValid() && contains(addr) != within.Contains(addr) {
				return false
			}
		}
	}
	return true
}
