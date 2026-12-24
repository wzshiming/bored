package noproxy

import "testing"

func TestMatchesCaptured(t *testing.T) {
	for _, test := range []struct {
		list []string
		want bool
	}{
		{},
		{list: []string{"10.0.0.0/8", "192.0.2.1", "example.com", "*.example.net", "example.org:53", "192.0.2.2/path"}},
		{list: []string{"example.com", " * "}, want: true},
		{list: []string{"192.0.2.1:53"}, want: true},
		{list: []string{"[2001:db8::1]:53"}, want: true},
	} {
		if got := MatchesCaptured(test.list); got != test.want {
			t.Errorf("MatchesCaptured(%q) = %v, want %v", test.list, got, test.want)
		}
	}
}
