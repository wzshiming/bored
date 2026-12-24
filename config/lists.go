package config

// List is a list of the section lists of the configuration. The routes match it by its name, with
// the kind list: mostly the domains and the networks of a destination. It holds its Entries and what each of its
// Sources lists, so that one list gathers the rules of one kind from several places.
type List struct {
	// Name is what the routes match it by, with the kind list.
	Name string `yaml:"name" json:"name"`
	// Entries are entries given here, as those of a file of the format text: an address, a CIDR or a domain, which
	// stands for itself and the domains under it; .example.com the domains under it alone, full:example.com the
	// domain alone, keyword:example the domains with that text in them and regexp:^ads[0-9]*\. those the regular
	// expression matches. Any of them after "!" is an exception: what it stands for is not of the list, whatever else
	// it holds, its sources included.
	Entries []string `yaml:"entries,omitempty" json:"entries,omitempty"`
	// Sources are the files and URLs of the list, each in its format.
	Sources []Source `yaml:"sources,omitempty" json:"sources,omitempty"`
}

// ItemName is the name of l.
func (l List) ItemName() string { return l.Name }

// Source is a file or a URL of a list, exactly one of the two.
type Source struct {
	// File is a file of the list; a leading tilde is the home directory and a leading dot that of bored.Options, as
	// for no_proxy. It is read at every reload.
	File string `yaml:"file,omitempty" json:"file,omitempty"`
	// URL is an http or https URL of such a file. It is downloaded, every Download.Interval, into
	// a file of the runtime, which it reads; until there is one the source holds nothing.
	URL string `yaml:"url,omitempty" json:"url,omitempty"`
	// Format names the format of File or URL, one of those below; empty, or auto, tells it by
	// the content.
	//   - text: one entry per line, written as Entries are, with comments after a hash sign.
	//   - abp: the filters of Adblock Plus: a filter of a whole host, as ||example.com^, is that host and the
	//     domains under it, and the exceptions, after @@, are not of the list; the filters of a path or of some
	//     requests of a host are left out.
	//   - autoproxy: the rules of AutoProxy, in base64 or not: the filters of abp, of which one of a path stands
	//     for its host.
	//   - clash: a rule provider of Clash or mihomo, YAML, text or the binary .mrs; option behavior, domain, ipcidr or
	//     classical.
	//   - singbox: the JSON source of a rule set of sing-box.
	//   - geosite and geoip: geosite.dat and geoip.dat of V2Ray and Xray; option code names the lists of the file to
	//     take, and attribute, of geosite, the attributes of the domains to take of them.
	Format string `yaml:"format,omitempty" json:"format,omitempty"`
	// Options are the options of Format, which each format defines for itself; text, abp, autoproxy and singbox take
	// none. Without a format, they are those of the format the content tells. Each is a list of its values.
	Options map[string][]string `yaml:"options,omitempty" json:"options,omitempty"`
	// Download is how URL is downloaded; it is only set with URL.
	Download Download `yaml:"download,omitempty" json:"download,omitempty,omitzero"`
}
