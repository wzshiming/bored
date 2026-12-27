package bored

import (
	"slices"

	"github.com/wzshiming/bored/internal/geoip"
	"github.com/wzshiming/bored/internal/lists"
	"github.com/wzshiming/bored/internal/ways/route"
)

// What a configuration may name, for a program that offers the choice.

// ListFormat is a format of lists, which a source of a list names by Name.
type ListFormat struct {
	Name string
	// Options are the names of the options the format takes, sorted.
	Options []string
}

// ListFormats are the formats of lists, sorted by name. That of an empty format, "auto", takes the options of all.
func ListFormats() []ListFormat {
	var formats []ListFormat
	for _, name := range lists.Formats() {
		format, _ := lists.FormatOf(name)
		options := slices.Clone(format.Options)
		slices.Sort(options)
		formats = append(formats, ListFormat{Name: name, Options: options})
	}
	return formats
}

// RouteKind is a kind of condition of a route, which its match names by Name.
type RouteKind struct {
	Name string
	// Values are all the values the kind takes, for one that has only these; nil for one that takes what is written.
	Values []string
	// Sniffs tells that the kind may need what the client sends first.
	Sniffs bool
}

// RouteKinds are the kinds of conditions of the routes, sorted by name.
func RouteKinds() []RouteKind {
	var kinds []RouteKind
	for _, name := range route.Kinds() {
		kind, _ := route.KindOf(name)
		kinds = append(kinds, RouteKind{Name: name, Values: slices.Clone(kind.Values), Sniffs: kind.Sniffs})
	}
	return kinds
}

// CountrySources are the databases geoip.country may name, sorted.
func CountrySources() []string { return geoip.CountrySources() }

// ASNSources are the databases geoip.asn may name, sorted.
func ASNSources() []string { return geoip.ASNSources() }
