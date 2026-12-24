package config

import "time"

// Download is how what the configuration names by URL is downloaded: the sources of the lists, the hosts files of the
// resolvers and the databases of geoip. What a field of theirs leaves empty is that of download at the top. The lists of
// no_proxy are downloaded as often as that tells, always directly.
type Download struct {
	// ForwardWay names the way of ways it is downloaded by. Empty here and at the top downloads it directly, through the
	// HTTP_PROXY and HTTPS_PROXY environment variables if set.
	ForwardWay string `yaml:"forward_way,omitempty" json:"forward_way,omitempty"`
	// Direct downloads it directly even when download at the top names a way. It is not set with ForwardWay, nor at the
	// top, which downloads directly without a way.
	Direct bool `yaml:"direct,omitempty" json:"direct,omitempty"`
	// Interval is how often it is downloaded again, an hour at least; empty or zero here and at the top means a day.
	// The databases of geoip do not take that at the top: without one of their own, each follows the schedule of its
	// upstream, as one interval for all would fetch a database that changes twice a month every day.
	Interval Duration `yaml:"interval,omitempty" json:"interval,omitempty,omitzero"`
}

// MinDownloadInterval is the shortest interval accepted, to keep the load on the servers low.
const MinDownloadInterval = time.Hour
