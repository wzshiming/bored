// Package handover lets a runtime without administrator privileges listen where one with them did just before.
package handover

import "net"

// Listener returns listener such that, once it is closed, a process of another user can listen at its address at once.
//
// macOS refuses the address to any user but root for as long as a connection that root accepted there lingers, half a
// minute after its end, whatever SO_REUSEADDR says. So the connections are marked as ones that do not stand in the way.
// The listener itself is not: nobody else is to share the address while it listens.
func Listener(listener net.Listener) net.Listener { return share(listener) }
