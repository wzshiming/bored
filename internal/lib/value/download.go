package value

import (
	"cmp"
	"fmt"
	"time"

	"github.com/wzshiming/bored/config"
)

// checkInterval checks the interval of d, named field, which is zero or MinDownloadInterval at least.
func checkInterval(d config.Download, field string) error {
	if interval := time.Duration(d.Interval); interval != 0 && interval < config.MinDownloadInterval {
		return fmt.Errorf("%s.interval %s is shorter than %s", field, interval, config.MinDownloadInterval)
	}
	return nil
}

// Within is d with what it leaves empty taken from top, that of download at the top: the way it goes by, its own when it
// names one, else none when it is direct, else that of top; and its interval, its own, else that of top, else
// the default one.
func Within(d config.Download, top config.Download) config.Download {
	within := config.Download{ForwardWay: d.ForwardWay, Interval: cmp.Or(d.Interval, top.Interval, config.Default().Download.Interval)}
	if d.ForwardWay == "" && !d.Direct {
		within.ForwardWay = top.ForwardWay
	}
	return within
}

// CheckDownload checks d, named field; hasWay tells the ways it may name.
func CheckDownload(d config.Download, field string, hasWay func(name string) bool) error {
	if d.ForwardWay != "" && d.Direct {
		return fmt.Errorf("%s.forward_way and %s.direct cannot both be set", field, field)
	}
	if err := CheckNamed(field+".forward_way", d.ForwardWay, "ways", hasWay); err != nil {
		return err
	}
	return checkInterval(d, field)
}
