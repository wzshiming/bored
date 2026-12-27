package bored

import (
	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns/hosts"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/noproxy"
	"github.com/wzshiming/bored/internal/sections"
	"github.com/wzshiming/bored/internal/tproxy"
	"github.com/wzshiming/bored/internal/tun"
)

// How the runtime reads what a configuration names, for a program that shows what it will do without running it.

// The sets of the TUN and TPROXY rules that the runtime fills: no_proxy with the IPs and CIDRs of the section no_proxy,
// fake_ip with the ranges of the fake addresses, tun_addresses with the addresses of the TUN while it runs, and ip_off
// with the public addresses of the families that are off.
const (
	NoProxySet      = capture.NoProxySet
	FakeIPSet       = capture.FakeIPSet
	TUNAddressesSet = capture.TUNAddressesSet
	IPOffSet        = capture.IPOffSet
)

// What the captures of a configuration take, without opening anything.
type (
	// CaptureFacts are what the captures go by beside their own sections.
	CaptureFacts = capture.Facts
	// TUNPlan is the device of a TUN with its routes, and the rules that decide the flows the routes take.
	TUNPlan = tun.Plan
	// TPROXYPlan is the capture TPROXY opens.
	TPROXYPlan = tproxy.Plan
	// HostsEntry is a name of a hosts file and its addresses.
	HostsEntry = hosts.Entry
)

var (
	// TUNPlanOf and TPROXYPlanOf are the plans of the sections tun and tproxy, which Validate took, whether they are
	// enabled or not, in a configuration of the facts, see CaptureFactsOf.
	TUNPlanOf    = tun.PlanOf
	TPROXYPlanOf = tproxy.PlanOf
	// ReachableRules is rules less each that one before it leaves unreached, which would keep them from being installed.
	ReachableRules = capture.Reachable
	// PublicPrefixes are the public networks of a family, IPv6 when is6: all of it but the blocks reserved by the IANA.
	PublicPrefixes = capture.PublicPrefixes
	// TUNAddressHosts are the addresses of a TUN of addresses, those of tun.addresses, as host prefixes, what the set
	// tun_addresses holds; the default ones when addresses is empty.
	TUNAddressHosts = capture.TUNAddressHosts
	// NoProxyCacheDir is where the URLs of no_proxy.from_file are downloaded, under Options.Dir.
	NoProxyCacheDir = noproxy.CacheDir
	// NoProxyList reads the no_proxy list of a section, sorted and without duplicates, from the files it names and the
	// downloads under Options.Dir, and tells report of the sources it cannot read, with line 0 for one that does not open;
	// a nil report logs them as the runtime does.
	NoProxyList = noproxy.GetList
	// NoProxyURLs are the URLs of a section no_proxy, which are downloaded.
	NoProxyURLs = noproxy.URLs
	// ParseNetwork reads an IP, as the network of that one address, or a CIDR, masked to its network.
	ParseNetwork = value.ParseNetwork
	// CacheFile is the file in a cache directory that holds what a URL served.
	CacheFile = value.CacheFile
	// ParseHosts reads a hosts file as the runtime does, one entry for each name, in the order they first come in.
	ParseHosts = hosts.ParseEntries
)

// CaptureFactsOf are the facts of conf. dir is Options.Dir. It reads the no_proxy list.
func CaptureFactsOf(conf *config.Config, dir string) CaptureFacts {
	return sections.CaptureFacts(conf, noproxy.GetList(conf.NoProxy, dir, nil))
}
