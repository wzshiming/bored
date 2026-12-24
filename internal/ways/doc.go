// Package ways is the section ways of the configuration: the ways out, each the servers gone through and the routes
// that send some of the connections on another way. It dials by them, see NewDialer, sniffs the connections their routes
// match by what the client sends, and tells the path a connection would take, see Trace.
package ways
