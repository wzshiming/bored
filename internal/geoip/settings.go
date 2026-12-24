package geoip

import (
	"fmt"
	"slices"

	"github.com/wzshiming/bored/config"
)

// Settings selects the databases and where they are.
type Settings struct {
	// Disabled turns IP location off: no database is opened, no name is resolved,
	// and lookups fail with ErrDisabled.
	Disabled bool
	// CountrySource names one of CountrySources; empty means the default one.
	CountrySource string
	// ASNSource names one of ASNSources; empty means the default one.
	ASNSource string
	// DownloadPath is the directory the databases are downloaded into, see value.CacheFile, which are
	// read anew once they change. A database that is not there fails the lookups.
	DownloadPath string
	// CachePath is the directory the databases are unpacked into, to be searched.
	CachePath string
	// ResolveNames resolves host names on this machine, to locate the addresses they point to.
	// The DNS queries do not go through any proxy.
	ResolveNames bool
}

// databases is s without the setting that leaves the databases alone.
func (s Settings) databases() Settings {
	s.ResolveNames = false
	return s
}

// Normalize fills in the default sources.
func (s Settings) Normalize() Settings {
	if s.CountrySource == "" {
		s.CountrySource = config.Default().GeoIP.Country
	}
	if s.ASNSource == "" {
		s.ASNSource = config.Default().GeoIP.ASN
	}
	return s
}

// Validate reports sources that are not listed.
func (s Settings) Validate() error {
	s = s.Normalize()
	if !slices.Contains(CountrySources(), s.CountrySource) {
		return fmt.Errorf("unknown country source %q", s.CountrySource)
	}
	if !slices.Contains(ASNSources(), s.ASNSource) {
		return fmt.Errorf("unknown ASN source %q", s.ASNSource)
	}
	return nil
}
