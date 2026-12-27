package sections

import (
	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns"
	"github.com/wzshiming/bored/internal/lib/capture"
)

// CaptureFacts are what the captures of conf, whose no_proxy list is noProxy, go by beside their own sections.
func CaptureFacts(conf *config.Config, noProxy []string) capture.Facts {
	facts := capture.Facts{NoProxy: noProxy, FakeRanges: dns.FakeRanges(conf.DNS.FakeIP), IP: conf.IP}
	if conf.TUN.Enabled {
		facts.TUNHosts = capture.TUNAddressHosts(conf.TUN.Addresses)
	}
	return facts
}
