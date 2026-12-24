package lists

import (
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
)

// Targets are what is to be downloaded for c, one for each of its sources in their order, zero for one that is a file of
// this machine or that Check would refuse. What a source leaves out of its download is that of top.
func Targets(c config.List, configDir string, top config.Download) []value.Target {
	targets := make([]value.Target, len(c.Sources))
	for i, s := range c.Sources {
		source, err := sourceOf(s, configDir)
		if err != nil || s.URL == "" {
			continue
		}
		download := value.Within(s.Download, top)
		targets[i] = value.Target{
			URL: s.URL, File: source.File, Way: download.ForwardWay, Interval: time.Duration(download.Interval),
			MaxSize: MaxSize, Timeout: time.Minute,
			Check: func(content []byte) error { return CheckContent(source.Format, source.Options, content) },
		}
	}
	return targets
}
