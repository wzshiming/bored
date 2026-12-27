package bored

import (
	"io"
	"net/netip"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns/hosts"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/noproxy"
	"github.com/wzshiming/bored/internal/sections"
	"github.com/wzshiming/bored/internal/tproxy"
	"github.com/wzshiming/bored/internal/tun"
	"github.com/wzshiming/netflow/rule"

	systproxy "github.com/wzshiming/tproxy"
	systun "github.com/wzshiming/tun"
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

// PlanTUN is what the TUN of conf, which Validate took, takes, whether it is enabled or not: the device with its routes,
// and the rules with the sets they name. dir is Options.Dir. It reads the no_proxy list, and opens nothing.
func PlanTUN(conf *config.Config, dir string) (systun.Config, []rule.Rule, rule.Sets) {
	plan := tun.PlanOf(conf.TUN, sections.CaptureFacts(conf, noproxy.GetList(conf.NoProxy, dir)))
	return plan.Device, plan.Rules, plan.Sets
}

// PlanTPROXY is the capture the TPROXY of conf opens, as PlanTUN tells of the TUN.
func PlanTPROXY(conf *config.Config, dir string) systproxy.Config {
	return tproxy.PlanOf(conf.TPROXY, sections.CaptureFacts(conf, noproxy.GetList(conf.NoProxy, dir))).Config
}

// ReachableRules is rules less each that one before it leaves unreached, which would keep them from being installed.
func ReachableRules(rules []rule.Rule, sets rule.Sets) []rule.Rule { return capture.Reachable(rules, sets) }

// PublicPrefixes are the public networks of a family, IPv6 when is6: all of it but the blocks reserved by the IANA.
func PublicPrefixes(is6 bool) []netip.Prefix { return capture.PublicPrefixes(is6) }

// TUNAddressHosts are the addresses of a TUN of addresses, those of tun.addresses, as host prefixes, what the set
// tun_addresses holds; the default ones when addresses is empty.
func TUNAddressHosts(addresses []string) []netip.Prefix { return capture.TUNAddressHosts(addresses) }

// NoProxyCacheDir is where the URLs of no_proxy.from_file are downloaded, under dir, Options.Dir.
func NoProxyCacheDir(dir string) string { return noproxy.CacheDir(dir) }

// NoProxyCacheFile is the file under dir that holds what url, of no_proxy.from_file, served.
func NoProxyCacheFile(dir, url string) string { return value.CacheFile(noproxy.CacheDir(dir), url) }

// HostsEntry is a name of a hosts file and its addresses.
type HostsEntry struct {
	Name      string
	Addresses []netip.Addr
}

// ParseHosts reads a hosts file as the runtime does, one entry for each name, in the order they first come in.
func ParseHosts(r io.Reader) ([]HostsEntry, error) {
	read, err := hosts.ParseEntries(r)
	if err != nil {
		return nil, err
	}
	var entries []HostsEntry
	for _, entry := range read {
		entries = append(entries, HostsEntry{Name: entry.Domain, Addresses: entry.Addresses})
	}
	return entries, nil
}
