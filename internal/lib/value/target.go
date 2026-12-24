package value

import "time"

// Target is a URL that is kept downloaded, the file it is kept in and how. The zero Target stands for what is not
// downloaded, as a file of this machine among the sources of a list.
type Target struct {
	URL, File string
	// Way names the way it is downloaded by, empty for none.
	Way string
	// Interval is how often it is downloaded again.
	Interval time.Duration
	// MaxSize is the most bytes it may have, and Timeout bounds its download, the body included.
	MaxSize int64
	Timeout time.Duration
	// Resumes tells that a transfer cut off midway goes on from there, for the large ones.
	Resumes bool
	// Check, unless nil, reports why content is not what the URL is taken for: such a download is not kept.
	Check func(content []byte) error
}
