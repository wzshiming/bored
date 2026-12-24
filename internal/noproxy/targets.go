package noproxy

import (
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
)

// Targets are what is to be downloaded for c, the URLs of from_file: always directly, and as often as top, download at the
// top, tells.
func Targets(c config.NoProxy, configDir string, top config.Download) []value.Target {
	download := value.Within(config.Download{Direct: true}, top)
	var targets []value.Target
	for _, url := range URLs(c) {
		targets = append(targets, value.Target{
			URL: url, File: value.CacheFile(CacheDir(configDir), url), Interval: time.Duration(download.Interval),
			MaxSize: 32 << 20, Timeout: 30 * time.Second,
		})
	}
	return targets
}
