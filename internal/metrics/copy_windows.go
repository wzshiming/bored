package metrics

// bulkBufferSize is the size of the buffers of a buffered copy in bulk. A write larger than the send buffer of a socket, 64 KiB unless it is set,
// completes only once the peer has acknowledged most of it, with nothing on its way until the next one. Where the buffer is larger, as those of the
// TUN are, 64 KiB at a time is faster than 128 or 256 as well: what is written is still in the processor's cache.
const bulkBufferSize = 64 << 10
