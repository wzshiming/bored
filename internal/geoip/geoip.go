package geoip

// Info is what is known of a public address.
type Info struct {
	// Country is the ISO 3166-1 alpha-2 code, empty when unknown.
	Country string
	// ASN is the number of the autonomous system, 0 when unknown.
	ASN uint32
}
