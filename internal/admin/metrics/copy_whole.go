//go:build !windows

package metrics

// bulkBufferSize is the size of the buffers of a buffered copy in bulk.
const bulkBufferSize = 256 << 10
