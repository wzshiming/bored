package sections

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/admin/api"
	"github.com/wzshiming/bored/internal/dns"
	"github.com/wzshiming/bored/internal/forwards"
	"github.com/wzshiming/bored/internal/geoip"
	"github.com/wzshiming/bored/internal/ip"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/lists"
	"github.com/wzshiming/bored/internal/proxies"
	"github.com/wzshiming/bored/internal/servers"
	"github.com/wzshiming/bored/internal/sshconfig"
	"github.com/wzshiming/bored/internal/tproxy"
	"github.com/wzshiming/bored/internal/tun"
	"github.com/wzshiming/bored/internal/udp"
	"github.com/wzshiming/bored/internal/ways"
)

// Validate checks conf as a whole, returning the first problem found. The messages name the offending field, as
// proxies[office].listen.
func Validate(conf *config.Config) error {
	_, err := check(conf)
	return err
}

// check is Validate, which returns the servers the hops of conf may name: Servers, and those of the SSH config, which it
// reads.
func check(conf *config.Config) (servers.Set, error) {
	if conf == nil {
		return servers.Set{}, errors.New("config is nil")
	}
	loaded, err := sshconfig.Load(conf.SSHConfig)
	if err != nil {
		return servers.Set{}, err
	}
	set := servers.NewSet(conf.Servers, loaded)
	return set, checkWith(conf, set)
}

// checkWith is check with the servers the hops of conf may name.
func checkWith(conf *config.Config, set servers.Set) error {
	if err := set.Check(); err != nil {
		return err
	}
	if err := lists.Check(conf.Lists); err != nil {
		return err
	}
	if err := ways.Check(conf.Ways, wayNames(conf, set)); err != nil {
		return err
	}
	if _, err := geoip.SettingsOf(conf.GeoIP, ""); err != nil {
		return err
	}
	if err := validateDownloads(conf); err != nil {
		return err
	}
	if err := udp.Check(conf.UDP, "udp"); err != nil {
		return err
	}
	if err := validateDNS(conf); err != nil {
		return err
	}
	if err := validateCapture(conf); err != nil {
		return err
	}
	used := addresses{}
	if err := validateEntries(conf, used); err != nil {
		return err
	}
	return validateEndpoints(conf, used)
}

// wayNames are what the ways may name.
func wayNames(c *config.Config, set servers.Set) ways.Names {
	return ways.Names{
		Server:   set.Has,
		List:     value.Has(c.Lists),
		Resolver: wayDNS(c.DNS.Resolvers),
	}
}

// wayDNS returns what checks that name, the dns of a way named field, is that of one of resolvers with servers.
func wayDNS(resolvers []config.Resolver) func(field, name string) error {
	byName := value.Index(resolvers)
	return func(field, name string) error {
		resolver, ok := byName[name]
		switch {
		case !ok:
			return config.Errorf("%s %q is not one of %s", config.Term(field), name, config.Term("dns.resolvers"))
		case len(resolver.Servers) == 0:
			// Without servers it asks the server a captured query was sent to, which the dial of a way has none of.
			return config.Errorf("%s %q names a resolver without servers, which asks the server each captured query was sent to: list servers in it", config.Term(field), name)
		}
		return nil
	}
}

// validateDownloads checks download at the top, and those of what is downloaded but the hosts files, which are checked
// with their resolvers.
func validateDownloads(c *config.Config) error {
	if c.Download.Direct {
		return config.Errorf("%s is only used by what is downloaded: without a way, download is direct", config.Term("download.direct"))
	}
	hasWay := value.Has(c.Ways)
	if err := value.CheckDownload(c.Download, "download", hasWay); err != nil {
		return err
	}
	if err := value.CheckDownload(c.GeoIP.Download, "geoip.download", hasWay); err != nil {
		return err
	}
	for _, list := range c.Lists {
		for i, source := range list.Sources {
			if err := value.CheckDownload(source.Download, fmt.Sprintf("%s.sources[%d].download", value.Item("lists", list.Name), i), hasWay); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateDNS checks that what names a resolver names one there is, and the resolvers: those the captured queries are
// answered by have servers of a family of ip, which is that of the captured traffic alone.
func validateDNS(c *config.Config) error {
	hasResolver := value.Has(c.DNS.Resolvers)
	for _, named := range []struct{ field, name string }{{"dns.default", c.DNS.Default}, {"tun.dns", c.TUN.DNS}, {"tproxy.dns", c.TPROXY.DNS}} {
		if err := value.CheckNamed(named.field, named.name, "dns.resolvers", hasResolver); err != nil {
			return err
		}
	}
	captured := func(name string) bool { return name == c.DNS.Default || name == c.TUN.DNS || name == c.TPROXY.DNS }
	return dns.Check(c.DNS, c.IP, captured, value.Has(c.Ways))
}

// validateCapture checks TUN and TPROXY, whether they run or not, and what they share.
func validateCapture(c *config.Config) error {
	if err := ip.Check(c.IP, "ip"); err != nil {
		return err
	}
	if err := dns.CheckFakeIP(c.DNS.FakeIP, "dns.fake_ip"); err != nil {
		return err
	}
	if err := validateFakeRanges(c, "dns.fake_ip"); err != nil {
		return err
	}
	hasWay := value.Has(c.Ways)
	if err := value.CheckNamed("tun.forward_way", c.TUN.ForwardWay, "ways", hasWay); err != nil {
		return err
	}
	if err := value.CheckNamed("tproxy.forward_way", c.TPROXY.ForwardWay, "ways", hasWay); err != nil {
		return err
	}
	if err := tun.Check(c.TUN, "tun", c.IP); err != nil {
		return err
	}
	return tproxy.Check(c.TPROXY, "tproxy")
}

// validateFakeRanges checks that the fake addresses, once enabled, are taken from ranges, those of the section named
// field or the default ones, out of the subnets of the addresses of the TUN.
func validateFakeRanges(c *config.Config, field string) error {
	fake := c.DNS.FakeIP
	for _, network := range dns.FakeRanges(fake) {
		ranges := config.Term(field + ".ranges")
		name := config.Errorf("%s %s", ranges, network)
		if len(fake.Ranges) == 0 {
			name = config.Errorf("the default range %s of %s", network, ranges)
		}
		for _, address := range value.OrDefault(c.TUN.Addresses, config.Default().TUN.Addresses) {
			if subnet, err := netip.ParsePrefix(address); err == nil && subnet.Masked().Overlaps(network) {
				return config.Errorf("%w overlaps the subnet of the TUN address %s: the TUN would keep its addresses for itself", name, address)
			}
		}
	}
	return nil
}

// The names the TUN and TPROXY go by among those of the proxies and the forwards, which none of these takes.
const (
	EntryTUN    = "tun"
	EntryTPROXY = "tproxy"
)

// validateEntries checks the proxies and the forwards, and has those that run listen on addresses none else does.
func validateEntries(c *config.Config, used addresses) error {
	if err := value.CheckNames("proxies", c.Proxies, checkEntryName); err != nil {
		return err
	}
	if err := value.CheckNames("forwards", c.Forwards, checkEntryName); err != nil {
		return err
	}
	hasProxy, hasWay, byName := value.Has(c.Proxies), value.Has(c.Ways), value.Index(c.Ways)
	for _, proxy := range c.Proxies {
		field := value.Item("proxies", proxy.Name)
		if err := proxies.Check(proxy, field, hasWay); err != nil {
			return err
		}
		if err := validateListenWay(field, proxy.ListenWay, byName); err != nil {
			return err
		}
		if proxy.IsEnabled() && proxy.ListenWay == "" {
			if err := used.claim(field, proxy.Listen); err != nil {
				return err
			}
		}
	}
	for _, forward := range c.Forwards {
		field := value.Item("forwards", forward.Name)
		if hasProxy(forward.Name) {
			return config.Errorf("%s has the name of a proxy: a forward and a proxy take different ones", config.Term(field))
		}
		if err := forwards.Check(forward, field, hasWay); err != nil {
			return err
		}
		if err := validateListenWay(field, forward.ListenWay, byName); err != nil {
			return err
		}
		if forward.IsEnabled() && forward.ListenWay == "" {
			if err := used.claim(field, forward.Listen); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateListenWay checks that name, the listen_way of what is named field, is empty or that of one of named, the ways, with a server
// to listen: its routes, which may lead to some, are of what is dialled.
func validateListenWay(field, name string, named map[string]config.Way) error {
	if name != "" && len(named[name].Hops) == 0 {
		return config.Errorf("%s %q names a way without hops, which has no server to listen", config.Term(field+".listen_way"), name)
	}
	return nil
}

// checkEntryName checks name, of a proxy or a forward of section.
func checkEntryName(section, name string) error {
	if err := value.CheckName(section, name); err != nil {
		return err
	}
	if name == EntryTUN || name == EntryTPROXY {
		return config.Errorf("%s: the name %q is that of the section %s", config.Term(section), name, name)
	}
	return nil
}

// validateEndpoints checks where the metrics and the API listen, on addresses none of used does.
func validateEndpoints(c *config.Config, used addresses) error {
	rest, metrics := c.Admin.API, c.Admin.Metrics
	if err := api.CheckEndpoints(rest); err != nil {
		return err
	}
	for i, endpoint := range []config.Endpoint{metrics, rest.Endpoint} {
		name := []string{"admin.metrics", "admin.api"}[i]
		if err := value.CheckEndpoint(endpoint, name); err != nil {
			return err
		}
		// The API shares the address of the metrics.
		shared := i == 1 && metrics.IsEnabled() && metrics.Listen.String() == endpoint.Listen.String()
		if endpoint.IsEnabled() && !shared {
			if err := used.claim(name, endpoint.Listen); err != nil {
				return err
			}
		}
	}
	return api.CheckAccess(rest)
}

// addresses are what listens on each address of this machine, by its name in the configuration.
type addresses map[string]string

// claim has owner listen on address, which nothing else may; one that leaves its port to the system is always free.
func (a addresses) claim(owner string, address config.Address) error {
	if address.AnyPort() {
		return nil
	}
	if other, ok := a[address.String()]; ok {
		return config.Errorf("%s %s is already used by %s", config.Term(owner+".listen"), address, config.Term(other))
	}
	a[address.String()] = owner
	return nil
}
