//go:build !windows

package metrics

import "io"

// writtenAtOnce is the most bytes one write to dst is to take: as many as there are, as a write goes on filling the
// send buffer while it waits.
func writtenAtOnce(io.Writer) int { return bulkBufferSize }
