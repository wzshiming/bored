package value

import (
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
)

// A download goes by the way it names, else directly when it is direct, else by that of download at the top, else
// directly.
func TestDownloadWithinGoesByItsWay(t *testing.T) {
	for _, test := range []struct {
		top, way string
		direct   bool
		want     string
	}{
		{"", "", false, ""},
		{"", "", true, ""},
		{"", "own", false, "own"},
		{"top", "", false, "top"},
		{"top", "", true, ""},
		{"top", "own", false, "own"},
		// Check refuses both set: the way wins all the same.
		{"top", "own", true, "own"},
	} {
		if got := Within((config.Download{ForwardWay: test.way, Direct: test.direct}), config.Download{ForwardWay: test.top}).ForwardWay; got != test.want {
			t.Errorf("the way of %q, %v within %q = %q, want %q", test.way, test.direct, test.top, got, test.want)
		}
	}
}

// A download is as often as it tells, else as download at the top does, else every day.
func TestDownloadWithinIsAsOften(t *testing.T) {
	own, top := config.Duration(2*time.Hour), config.Duration(12*time.Hour)
	for _, test := range []struct{ own, top, want config.Duration }{
		{own, top, own}, {0, top, top}, {own, 0, own}, {0, 0, config.Default().Download.Interval},
	} {
		if got := Within((config.Download{Interval: test.own}), config.Download{Interval: test.top}).Interval; got != test.want {
			t.Errorf("the interval of %v within %v = %v, want %v", test.own, test.top, got, test.want)
		}
	}
}
