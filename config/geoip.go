package config

// GeoIP is the section geoip of the configuration. It selects the databases that tell the country and the autonomous
// system of an address, which the routes match by geoip and asn. They are downloaded once a route needs
// them, or the endpoint geoip of the API is asked for a public address.
type GeoIP struct {
	// Enabled locates addresses; unset is true, and false downloads and uses no database.
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Country names the country database, one of github.com/wzshiming/iplocation; empty means sapics-geolite2-country.
	Country string `yaml:"country,omitempty" json:"country,omitempty"`
	// ASN names the autonomous system database, one of them too; empty means sapics-origin-asn.
	ASN string `yaml:"asn,omitempty" json:"asn,omitempty"`
	// ResolveDomains resolves a destination given as a domain on this machine, for the routes to match its addresses.
	// The queries bypass the proxies, and the answer may differ from what the far side of a way resolves. Unset means
	// true; false has such a destination match by its domain alone.
	ResolveDomains *bool `yaml:"resolve_domains,omitempty" json:"resolve_domains,omitempty"`
	// Download is how the databases are downloaded.
	Download Download `yaml:"download,omitempty" json:"download,omitempty,omitzero"`
}

// IsEnabled reports whether addresses are located, as they are unless it is turned off.
func (c GeoIP) IsEnabled() bool { return isOn(c.Enabled) }
