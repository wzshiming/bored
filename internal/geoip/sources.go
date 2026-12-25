package geoip

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/wzshiming/iplocation"
	"github.com/wzshiming/iplocation/source"
)

// aliases are names in source.Sources that repeat another database: deprecated
// sapics names and alternative spellings of tdulcet ones.
var aliases = map[string]bool{
	"sapics-routeviewsasndbip-asn": true,
	"sapics-asn-country":           true,
	"sapics-geoasn-country":        true,
	"sapics-geowhoisasn-country":   true,
	"tdulcet-geowhoisasn-country":  true,
	"tdulcet-geolite2-en-city":     true,
}

// CountrySources lists the databases that tell an address's country: country
// and city databases, and the ip2asn database whose AS records carry a country.
func CountrySources() []string {
	return sourceNames(func(name string) bool {
		return strings.HasSuffix(name, "-country") || strings.HasSuffix(name, "-city")
	})
}

// ASNSources lists the databases that tell an address's autonomous system.
func ASNSources() []string {
	return sourceNames(func(name string) bool { return strings.HasSuffix(name, "-asn") })
}

func sourceNames(match func(string) bool) []string {
	var names []string
	for name := range source.Sources {
		if match(name) && !aliases[name] {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// open makes private copies of the selected sources, read from DownloadPath and unpacked under CachePath.
func (s Settings) open() (*readers, error) {
	s = s.Normalize()
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if s.DownloadPath == "" || s.CachePath == "" {
		return nil, errors.New("geoip: no download or cache path")
	}
	opts := []iplocation.LazyDBOption{
		iplocation.WithCachePath(s.CachePath),
		iplocation.WithUpdateInterval(checkInterval),
		iplocation.WithTransport(fileTransport{s.DownloadPath}),
	}
	country, err := source.New(s.CountrySource, opts...)
	if err != nil {
		return nil, err
	}
	// One database that tells both is opened once: Windows does not replace a file another copy has mapped.
	asn := country
	if source.Sources[s.ASNSource] != source.Sources[s.CountrySource] {
		asn, err = source.New(s.ASNSource, opts...)
		if err != nil {
			return nil, err
		}
	}
	return &readers{country: countryReader(country), asn: asnReader(asn)}, nil
}

// record holds the fields geoip reads from any of the iplocation models,
// which share these JSON names.
type record struct {
	CountryCode    string `json:"countryCode"`
	AsNumber       string `json:"asNumber"`
	AsOrganization string `json:"asOrganization"`
	Name           string `json:"name"`
}

// readRecord returns a zero record without an error when the database has no record of addr.
func readRecord(src source.Source, addr netip.Addr) (record, error) {
	var rec record
	v, err := src.Lookup(addr)
	if err != nil {
		if errors.Is(err, iplocation.ErrNotFound) {
			return rec, nil
		}
		return rec, err
	}
	data, err := json.Marshal(v)
	if err != nil {
		return rec, err
	}
	return rec, json.Unmarshal(data, &rec)
}

func countryReader(src source.Source) func(netip.Addr) (string, error) {
	return func(addr netip.Addr) (string, error) {
		rec, err := readRecord(src, addr)
		return normalizeCountry(rec.CountryCode), err
	}
}

func asnReader(src source.Source) func(netip.Addr) (uint32, string, error) {
	return func(addr netip.Addr) (uint32, string, error) {
		rec, err := readRecord(src, addr)
		if err != nil {
			return 0, "", err
		}
		asn, _ := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(rec.AsNumber), "AS"), 10, 32)
		if asn == 0 {
			return 0, "", nil
		}
		return uint32(asn), cmp.Or(rec.AsOrganization, rec.Name), nil
	}
}

// normalizeCountry keeps two-letter codes; databases mark unknown countries with placeholders such as "None" or "ZZ".
func normalizeCountry(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if len(code) != 2 || code == "ZZ" {
		return ""
	}
	return code
}
