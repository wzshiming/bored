package dns

import (
	"testing"

	"github.com/wzshiming/bored/config"
)

// TestCaptureResolver has the TUN and TPROXY answer by the resolver their dns names, or else by the default one, or
// else by none.
func TestCaptureResolver(t *testing.T) {
	dns := config.DNS{Default: "remote", Resolvers: resolvers{{Name: "lan"}, {Name: "remote"}}}
	if got := CaptureResolver(dns, "lan"); got != "lan" {
		t.Errorf("CaptureResolver(lan) = %q", got)
	}
	if got := CaptureResolver(dns, ""); got != "remote" {
		t.Errorf("CaptureResolver of no name = %q, want the default", got)
	}
	// Without a default, a capture that names none asks the server each query was sent to.
	dns.Default = ""
	if got := CaptureResolver(dns, ""); got != "" {
		t.Errorf("CaptureResolver without a default = %q, want none", got)
	}
}
