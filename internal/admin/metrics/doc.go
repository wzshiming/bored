// Package metrics counts the traffic of the rules: per rule, hop of the way and target, with the process that opened
// each connection (from package sockowner) and the names its addresses resolved from. The Registry wraps the dialers of
// the runtime, Connections tells the live ones, and NewHandler serves the same counters to Prometheus, with the state of
// the rules beside them, see NewStateCollector.
package metrics
