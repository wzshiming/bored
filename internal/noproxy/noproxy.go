package noproxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/log"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/netflow/rule"
)

// domainsOf are the domains of a no_proxy entry as the rules write them: example.com matches the domain and those
// under it, .example.com and *.example.com those under it, as package hostmatcher reads them; an IP, a CIDR and "*" are
// none, and neither is a pattern the rules cannot write. The port of an entry is left out.
func domainsOf(entry string) []string {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(entry)), ".")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = strings.TrimSuffix(h, ".")
	}
	if host == "" || host == "*" {
		return nil
	}
	if _, err := netip.ParsePrefix(host); err == nil {
		return nil
	}
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return nil
	}
	var domains []string
	switch {
	case strings.HasPrefix(host, "*."):
		domains = []string{host}
	case strings.HasPrefix(host, "."):
		domains = []string{"*" + host}
	default:
		domains = []string{host, "*." + host}
	}
	return slices.DeleteFunc(domains, func(domain string) bool { return rule.CheckDomain(domain) != nil })
}

// CacheDir is where the URLs of from_file are downloaded, under the config directory,
// see value.CacheFile.
func CacheDir(configDir string) string {
	return filepath.Join(configDir, "cache", "no_proxy")
}

// URLs are the sources of from_file that are http or https URLs.
func URLs(c config.NoProxy) []string {
	return slices.DeleteFunc(slices.Clone(c.FromFile), func(file string) bool { return !value.IsHTTP(file) })
}

// openSource opens a source of from_file: what an http or https URL was downloaded into, or a local file, a path or a
// file URL, whose leading "~" is the home directory and leading "." configDir.
func openSource(configDir, file string) (*os.File, error) {
	if value.IsHTTP(file) {
		return os.Open(value.CacheFile(CacheDir(configDir), file))
	}
	u, err := url.Parse(file)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "" && u.Scheme != "file" {
		return nil, fmt.Errorf("unknown scheme %s", u.Scheme)
	}
	path, err := value.LocalPath(configDir, u.Path)
	if err != nil {
		return nil, err
	}
	return os.Open(path)
}

// GetList is Read, which logs the sources that cannot be read.
func GetList(c config.NoProxy, configDir string) []string {
	return Read(c, configDir, func(err error, file string, line int) {
		if line == 0 {
			log.Error(err, "Open File", "file", file)
			return
		}
		log.Error(err, "Open File", "file", file, "line", line)
	})
}

// Read merges the entries of every source, sorted and without duplicates; configDir resolves the files that start
// with "." and holds the downloads. A source that cannot be read is told to report, with line 0 when it does not open,
// and skipped, and one not downloaded yet skipped.
func Read(c config.NoProxy, configDir string, report func(err error, file string, line int)) []string {
	set := map[string]struct{}{}
	for _, item := range c.List {
		addEntries(set, item)
	}
	for _, env := range c.FromEnv {
		addEntries(set, os.Getenv(env))
	}
	for _, file := range c.FromFile {
		f, err := openSource(configDir, file)
		if value.IsHTTP(file) && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			report(err, file, 0)
			continue
		}
		reader := bufio.NewReader(f)
		for i := 0; ; i++ {
			line, _, err := reader.ReadLine()
			if err != nil {
				if err != io.EOF {
					report(err, file, i+1)
				}
				break
			}
			addEntries(set, string(line))
		}
		f.Close()
	}
	list := make([]string, 0, len(set))
	for item := range set {
		list = append(list, item)
	}
	sort.Strings(list)
	return list
}

// addEntries adds the comma-separated entries of val to set, trimmed of whitespace.
func addEntries(set map[string]struct{}, val string) {
	val = strings.TrimSpace(val)
	if val == "" {
		return
	}
	for _, m := range strings.Split(val, ",") {
		m = strings.TrimSpace(m)
		set[m] = struct{}{}
	}
}

// Domains are the domains of list, the entries of GetList, as the rules write them.
func Domains(list []string) []string {
	var domains []string
	for _, entry := range list {
		domains = append(domains, domainsOf(entry)...)
	}
	return domains
}

// MatchesCaptured reports whether an entry of list, that of GetList, may still match the destination of a captured flow: "*"
// or an IP with a port. The rules of the captures let the flows to its IPs and CIDRs through before, and the destination
// is an IP, no domain.
func MatchesCaptured(list []string) bool {
	return slices.ContainsFunc(list, func(entry string) bool {
		entry = strings.TrimSpace(entry)
		if entry == "*" {
			return true
		}
		if strings.Contains(entry, "/") {
			return false
		}
		host, _, err := net.SplitHostPort(entry)
		if err != nil {
			return false
		}
		_, err = netip.ParseAddr(host)
		return err == nil
	})
}
