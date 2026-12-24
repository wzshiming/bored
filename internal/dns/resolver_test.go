package dns

import "github.com/wzshiming/bored/config"

// resolvers are the resolvers of a DNS.
type resolvers = []config.Resolver

// defaultDNS is the DNS of one resolver, d, the default, of servers.
func defaultDNS(servers ...string) config.DNS {
	return config.DNS{Default: "d", Resolvers: resolvers{{Name: "d", Servers: servers}}}
}

// settings are a DNS and the families of the captured traffic, for the tables of the checks.
type settings struct {
	ip  config.IP
	dns config.DNS
}

// check checks the resolvers of s, the default one of which answers the captured queries.
func (s settings) check() error {
	captured := func(name string) bool { return name == s.dns.Default }
	return Check(s.dns, s.ip, captured, func(string) bool { return false })
}
