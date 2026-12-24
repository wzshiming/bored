package value

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
)

// CacheFile is the file in dir that holds what url served: what downloads it keeps the body there, and what is
// configured by it reads it from there. Replace it at once, by a rename, as it may be being read.
func CacheFile(dir, url string) string {
	sum := sha256.Sum256([]byte(url))
	return filepath.Join(dir, hex.EncodeToString(sum[:16]))
}
