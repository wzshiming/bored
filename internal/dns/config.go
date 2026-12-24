package dns

import (
	"cmp"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
)

// CaptureResolver is the name of the resolver that answers the queries captured by what names it dns: that one, or else
// the default; empty for none, which asks the server each query was sent to.
func CaptureResolver(c config.DNS, name string) string { return cmp.Or(name, c.Default) }

// Check checks the resolvers: their servers parse, as config.Resolver.Servers holds them, they are asked through one of the ways
// hasWay tells or from this machine, and their hosts map domains to addresses. The servers may be of any family but for
// those of the resolvers the captured queries are answered by, which captured tells: these are of one ip keeps.
func Check(c config.DNS, families config.IP, captured, hasWay func(name string) bool) error {
	if err := value.CheckNames("dns.resolvers", c.Resolvers, value.CheckName); err != nil {
		return err
	}
	for _, resolver := range c.Resolvers {
		family := config.IP{}
		if captured(resolver.Name) {
			family = families
		}
		if err := checkResolver(resolver, value.Item("dns.resolvers", resolver.Name), family, hasWay); err != nil {
			return err
		}
	}
	return nil
}
