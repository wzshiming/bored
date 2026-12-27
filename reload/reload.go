// Package reload has a program that runs a runtime be told, by another, to read its configuration file again: that one
// writes the file, then calls Send, and the runtime's calls Reload as Notify tells. The signal is SIGHUP, and on
// Windows, which has none, a named event.
package reload

// ask asks for a reload on signals; one that waits already answers for the next too.
func ask(signals chan<- struct{}) {
	select {
	case signals <- struct{}{}:
	default:
	}
}
