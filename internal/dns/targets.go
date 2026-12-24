package dns

import (
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
)

// Targets are what is to be downloaded for the HostsFiles of r, one for each in their order, zero for one that is a file of
// this machine. What one leaves out of its download is that of top; check reports why a content is no hosts file, of which
// maxSize is the most bytes that are read.
func Targets(r config.Resolver, configDir string, top config.Download, maxSize int64, check func(content []byte) error) []value.Target {
	targets := make([]value.Target, len(r.HostsFiles))
	for i, file := range r.HostsFiles {
		if file.URL == "" {
			continue
		}
		download := value.Within(file.Download, top)
		targets[i] = value.Target{
			URL: file.URL, File: value.CacheFile(HostsCacheDir(configDir), file.URL),
			Way: download.ForwardWay, Interval: time.Duration(download.Interval),
			MaxSize: maxSize, Timeout: time.Minute, Check: check,
		}
	}
	return targets
}
