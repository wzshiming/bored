package engine

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns"
	"github.com/wzshiming/bored/internal/download"
	"github.com/wzshiming/bored/internal/geoip"
	"github.com/wzshiming/bored/internal/lib/log"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/lists"
	"github.com/wzshiming/bored/internal/noproxy"
	"github.com/wzshiming/bored/internal/ways"
)

// The groups of the downloads: those of each list and of the hosts files of each resolver after their prefix, by name.
const (
	groupLists     = "list/"
	groupHosts     = "hosts/"
	groupNoProxy   = "no_proxy"
	groupDatabases = "geoip"
)

// planOf tells what conf, a valid configuration, has downloaded under dir.
func planOf(conf *config.Config, dir string) download.Plan {
	p := download.Plan{
		Groups:   map[string][]value.Target{groupNoProxy: noproxy.Targets(conf.NoProxy, dir, conf.Download)},
		OnDemand: map[string]download.OnDemand{},
	}
	for _, list := range conf.Lists {
		p.Groups[groupLists+list.Name] = lists.Targets(list, dir, conf.Download)
	}
	for _, r := range conf.DNS.Resolvers {
		p.Groups[groupHosts+r.Name] = dns.Targets(r, dir, conf.Download, lists.MaxSize, lists.CheckHosts)
	}
	if settings, err := geoip.SettingsOf(conf.GeoIP, dir); err == nil {
		p.OnDemand[groupDatabases] = download.OnDemand{
			Needed: slices.ContainsFunc(conf.Ways, ways.Locates),
			Key: struct {
				settings geoip.Settings
				own, top config.Download
			}{settings, conf.GeoIP.Download, conf.Download},
			Targets: func() []value.Target { return settings.Targets(conf.GeoIP.Download, conf.Download) },
		}
	}
	return p
}

// takeDownloads reads the files of the configuration again, as some were downloaded, and then calls done. The downloads
// that end before it comes to it share one read.
func (a *Engine) takeDownloads(done func()) {
	a.rereadsMu.Lock()
	defer a.rereadsMu.Unlock()
	a.rereads = append(a.rereads, done)
	if len(a.rereads) != 1 {
		return
	}
	a.wg.Go(func() {
		a.rereadMu.Lock()
		defer a.rereadMu.Unlock()
		a.rereadsMu.Lock()
		rereads := a.rereads
		a.rereads = nil
		a.rereadsMu.Unlock()
		if err := a.reread(); err != nil {
			log.Error(err, "Read the downloads")
		}
		for _, done := range rereads {
			done()
		}
	})
}

// listStatuses are the states of the lists and of their downloads.
func (a *Engine) listStatuses() []lists.Status {
	return withDownloads(a.lists.Status(), func(name string) []download.Status { return a.downloads.Status(groupLists + name) })
}

// hostsFileStatuses are the states of the hosts files of the resolvers and of their downloads.
func (a *Engine) hostsFileStatuses() []lists.Status {
	return withDownloads(a.hostsFiles.Status(), func(name string) []download.Status { return a.downloads.Status(groupHosts + name) })
}

// databaseDownloads tells whether an IP location database is being downloaded, and why the last download of one failed.
func (a *Engine) databaseDownloads() (loading bool, failure string) {
	for _, status := range a.downloads.Status(groupDatabases) {
		loading, failure = loading || status.Loading, cmp.Or(failure, status.Error)
	}
	return loading, failure
}

// refreshList reads the files of the list called name again, and has its URLs downloaded again, without waiting for it.
func (a *Engine) refreshList(name string) error {
	if !a.lists.Refresh(name) {
		return fmt.Errorf("no such list: %s", name)
	}
	a.downloads.Refresh(groupLists + name)
	return nil
}

// refreshHostsFiles is refreshList of the hosts files of the resolver called name.
func (a *Engine) refreshHostsFiles(name string) error {
	if !a.hostsFiles.Refresh(name) {
		return fmt.Errorf("no such resolver with hosts files: %s", name)
	}
	a.downloads.Refresh(groupHosts + name)
	return nil
}

// withDownloads is statuses with the state of the downloads of their sources, by the name of each.
func withDownloads(statuses []lists.Status, of func(name string) []download.Status) []lists.Status {
	told := make([]lists.Status, 0, len(statuses))
	for _, status := range statuses {
		status.Sources = slices.Clone(status.Sources)
		for i, download := range of(status.Name) {
			if i >= len(status.Sources) {
				break
			}
			source := &status.Sources[i]
			source.Loading = download.Loading
			if !download.Updated.IsZero() {
				source.Updated = download.Updated
			}
			if download.Error != "" {
				source.Error = download.Error
			}
		}
		told = append(told, status)
	}
	return told
}
