// Package capture is what the TUN and the TPROXY capture have in common. Handler serves the TCP and UDP flows a TUN
// device or a packet filter (tproxy) captures through a dialer and a UDP listen config; Facts make the rules of a
// capture and the sets they name; Run serves a capture, whose plan a Live changes in place; a FakePool holds the fake
// addresses both answer with; and Sockets are those that escape the packet filter.
package capture
