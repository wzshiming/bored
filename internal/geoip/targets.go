package geoip

import (
	"cmp"
	"strings"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/log"
	"github.com/wzshiming/bored/internal/lib/value"
)

// Targets tells what is to be downloaded for the databases of s, by download, that of the section, and top, that at the
// top. One that sets no interval of its own has each database follow the schedule of its upstream, whatever top tells.
func (s Settings) Targets(download, top config.Download) []value.Target {
	urls, err := s.URLs()
	if err != nil {
		log.Warn("Find the IP location databases", "err", err)
	}
	targets := make([]value.Target, len(urls))
	for i, url := range urls {
		targets[i] = value.Target{
			URL: url, File: s.File(url), Way: value.Within(download, top).ForwardWay,
			Interval: cmp.Or(time.Duration(download.Interval), schedule(url)),
			MaxSize:  2 << 30, Timeout: 30 * time.Minute, Resumes: true,
		}
	}
	return targets
}

// schedule is how often the database at url is published, and so asked for when the config sets no interval.
func schedule(url string) time.Duration {
	const day = 24 * time.Hour
	switch {
	case strings.Contains(url, "/dbip-"), strings.Contains(url, "/ip2location-"):
		return 15 * day
	case strings.Contains(url, "/geolite2-") && strings.Contains(url, "tdulcet"):
		return 7 * day
	case strings.Contains(url, "/geolite2-"):
		return 3 * day
	case strings.Contains(url, "/iptoasn.com/"):
		return day / 2
	}
	return day
}
