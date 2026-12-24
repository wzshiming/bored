package sections

import (
	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns"
	"github.com/wzshiming/bored/internal/lists"
)

// HostsLists are the hosts files of the resolvers of c for package lists, see lists.NewHosts, by the name of the
// resolver, of those that have any; one that Validate would refuse is left out.
func HostsLists(c *config.Config, configDir string) map[string]lists.List {
	converted := map[string]lists.List{}
	for _, r := range c.DNS.Resolvers {
		files, err := dns.LocalHostsFiles(r, configDir)
		if err != nil || len(files) == 0 {
			continue
		}
		var list lists.List
		for _, file := range files {
			list.Sources = append(list.Sources, lists.Source{File: file.Path, Downloaded: file.Downloaded})
		}
		converted[r.Name] = list
	}
	return converted
}
