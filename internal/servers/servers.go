package servers

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
)

// Set are the servers the hops may name.
type Set struct {
	// configured are those of the section servers.
	configured []config.Server
	// urls are what each server stands for by its name, those of the SSH config among them.
	urls map[string]config.Hop
}

// NewSet are configured, the servers of the section, and loaded, those of the SSH config by name, see sshconfig.Load, of
// which one that has the name of a configured one is left out.
func NewSet(configured []config.Server, loaded map[string]config.Hop) Set {
	urls := make(map[string]config.Hop, len(configured)+len(loaded))
	maps.Copy(urls, loaded)
	for _, server := range configured {
		urls[server.Name] = server.URLs
	}
	return Set{configured: configured, urls: urls}
}

// Servers are the configured servers, then those of the SSH config, by name in order.
func (s Set) Servers() []config.Server {
	all := slices.Clone(s.configured)
	for _, name := range slices.Sorted(maps.Keys(s.urls)) {
		if !slices.ContainsFunc(s.configured, func(server config.Server) bool { return server.Name == name }) {
			all = append(all, config.Server{Name: name, URLs: s.urls[name]})
		}
	}
	return all
}

// Listed is a server the hops may name, as the API tells it: without its URLs, which may have credentials.
type Listed struct {
	Name string `json:"name"`
	// Section is the section of the configuration it is of: servers or ssh_config.
	Section string `json:"section"`
}

// List lists all, those Set.Servers returned, of which the first configured are of the section servers.
func List(all []config.Server, configured int) []Listed {
	list := make([]Listed, len(all))
	for i, server := range all {
		list[i] = Listed{Name: server.Name, Section: "ssh_config"}
		if i < configured {
			list[i].Section = "servers"
		}
	}
	return list
}

// Has tells whether there is a server of the name.
func (s Set) Has(name string) bool { _, ok := s.urls[name]; return ok }

// Check checks the configured servers: their names, and what they stand for, none of which leads back to the server.
func (s Set) Check() error {
	err := value.CheckNames("servers", s.configured, func(section, name string) error {
		if err := value.CheckServerName(name); err != nil {
			return fmt.Errorf("%s: the name %w", section, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, server := range s.configured {
		if err := value.CheckHop(server.URLs, value.Item("servers", server.Name)+".urls", s.Has); err != nil {
			return err
		}
	}
	for _, server := range s.configured {
		if loop := value.FindLoop(server.Name, func(name string) []string { return s.urls[name] }); loop != nil {
			return fmt.Errorf("%s leads back round a loop of servers: %s", value.Item("servers", server.Name), strings.Join(loop, " → "))
		}
	}
	return nil
}

// ResolveHops is hops with the URLs of the servers they name in place of their names, each once.
func (s Set) ResolveHops(hops []config.Hop) []config.Hop {
	if len(hops) == 0 {
		return hops
	}
	resolved := make([]config.Hop, len(hops))
	for i, hop := range hops {
		resolved[i] = s.appendURLs(make(config.Hop, 0, len(hop)), hop, map[string]bool{})
	}
	return resolved
}

// appendURLs adds to urls those hop stands for, each once; seen are the servers already gone through, each of which adds
// its URLs once.
func (s Set) appendURLs(urls, hop config.Hop, seen map[string]bool) config.Hop {
	for _, entry := range hop {
		server, ok := s.urls[entry]
		switch {
		case ok && !value.IsURL(entry):
			if !seen[entry] {
				seen[entry] = true
				urls = s.appendURLs(urls, server, seen)
			}
		case !slices.Contains(urls, entry):
			urls = append(urls, entry)
		}
	}
	return urls
}
