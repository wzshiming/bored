// Package dial dials through a way of proxy hops (chain.go, balancer.go, hop.go), with retries (retry.go) and a log of
// the dials (logdialer.go).
//
// The client a dial is made for travels in its context (client.go), so that the traffic is attributed to it.
package dial
