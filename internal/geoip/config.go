package geoip

import (
	"path/filepath"

	"github.com/wzshiming/bored/config"
)

// DownloadDir is where the databases are downloaded, under the config directory, see
// value.CacheFile.
func DownloadDir(configDir string) string {
	return filepath.Join(configDir, "cache", "iplocation-downloads")
}

// CacheDir is where the runtime keeps the databases as it reads them, under the config directory.
func CacheDir(configDir string) string {
	return filepath.Join(configDir, "cache", "iplocation")
}

// SettingsOf are the settings of c, caching under configDir.
func SettingsOf(c config.GeoIP, configDir string) (Settings, error) {
	s := Settings{
		Disabled:      !c.IsEnabled(),
		CountrySource: c.Country,
		ASNSource:     c.ASN,
		DownloadPath:  DownloadDir(configDir),
		CachePath:     CacheDir(configDir),
		ResolveNames:  c.ResolveDomains == nil || *c.ResolveDomains,
	}
	if err := s.Validate(); err != nil {
		return s, config.Errorf("%s: %w", config.Term("geoip"), err)
	}
	return s.Normalize(), nil
}
