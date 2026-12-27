package dns

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
)

// HostsCacheDir is where the hosts files of the DNS are downloaded, under the config directory.
func HostsCacheDir(configDir string) string {
	return filepath.Join(configDir, "cache", "hosts")
}

// LocalHostsFiles are the files HostsFiles are read from: their own, resolved against configDir, or those their URLs are
// downloaded into.
func LocalHostsFiles(r config.Resolver, configDir string) ([]value.LocalFile, error) {
	var files []value.LocalFile
	for i, source := range r.HostsFiles {
		file, err := value.Location(source).Local(configDir, HostsCacheDir(configDir))
		if err == nil && file.Path == "" {
			err = errors.New("has no file")
		}
		if err != nil {
			return files, config.Errorf("hosts_files[%d] %w", i, err)
		}
		files = append(files, file)
	}
	return files, nil
}

// ParsedServers are the servers of the resolver, which Check checked.
func ParsedServers(r config.Resolver) []Server {
	return parseServers(r.Servers)
}

// checkResolver checks r, named field, whose servers are of a family ip keeps; hasWay tells the ways it may name.
func checkResolver(r config.Resolver, field string, families config.IP, hasWay func(name string) bool) error {
	if err := checkServers(field+".servers", r.Servers, families); err != nil {
		return err
	}
	if r.ForwardWay != "" && r.Direct {
		return config.Errorf("%s and %s cannot both be set", config.Term(field+".forward_way"), config.Term(field+".direct"))
	}
	if err := value.CheckNamed(field+".forward_way", r.ForwardWay, "ways", hasWay); err != nil {
		return err
	}
	if err := value.CheckDuration(field+".idle", r.Idle); err != nil {
		return err
	}
	if err := checkHosts(field+".hosts", r.Hosts); err != nil {
		return err
	}
	for i, file := range r.HostsFiles {
		if err := value.CheckDownload(file.Download, fmt.Sprintf("%s.hosts_files[%d].download", field, i), hasWay); err != nil {
			return err
		}
	}
	if _, err := LocalHostsFiles(r, ""); err != nil {
		return config.Errorf("%s.%w", config.Term(field), err)
	}
	return nil
}
