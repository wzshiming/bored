package dns

import (
	"sync/atomic"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns/hosts"
	"github.com/wzshiming/bored/internal/lib/log"
)

// LiveHosts are the hosts of the resolvers as the configuration of the moment has them: a change of them takes effect in
// what runs, without restarting it. The zero value has none.
type LiveHosts struct {
	// byName are those of each resolver by its name; nil before the first Set.
	byName atomic.Pointer[map[string]hosts.Sources]
}

// Set has the queries each resolver of c answers answered by its hosts from now on, see hostsOf. files returns the hosts
// files of the resolver of a name, as they are at each lookup.
func (h *LiveHosts) Set(c config.DNS, files func(name string) hosts.Source) {
	system := systemHosts()
	byName := make(map[string]hosts.Sources, len(c.Resolvers))
	for _, r := range c.Resolvers {
		byName[r.Name] = hostsOf(r, files(r.Name), system)
	}
	h.byName.Store(&byName)
}

// Of returns the hosts the queries of the resolver called name are answered by first, as they are at each call; nil
// for none.
func (h *LiveHosts) Of(name string) func() hosts.Source {
	return func() hosts.Source {
		if byName := h.byName.Load(); byName != nil {
			if sources := (*byName)[name]; len(sources) != 0 {
				return sources
			}
		}
		return nil
	}
}

// hostsOf are the hosts of r a query it answers is answered by first: those of its hosts, then files, its
// hosts files, then system, the hosts file of the system, with its system_hosts; nil without any.
func hostsOf(r config.Resolver, files hosts.Source, system func() *hosts.File) hosts.Sources {
	var sources hosts.Sources
	if table := hosts.New(HostEntries(r)); table.Len() != 0 {
		sources = append(sources, table)
	}
	if len(r.HostsFiles) != 0 && files != nil {
		sources = append(sources, files)
	}
	if r.SystemHosts {
		sources = append(sources, system())
	}
	return sources
}

// systemHosts returns the hosts file of the system, read once now, so that a file that cannot be read is told of at
// the reload rather than at a query, and whose reads that fail later are logged; the resolvers that answer by it share it.
func systemHosts() func() *hosts.File {
	var file *hosts.File
	return func() *hosts.File {
		if file == nil {
			path := hosts.SystemPath()
			file = hosts.NewFile(path, func(err error) { log.Error(err, "Open File", "file", path) })
			if err := file.Refresh(); err != nil {
				log.Error(err, "Open File", "file", path)
			}
		}
		return file
	}
}
