package config

// NoProxy lists the hosts and networks that bypass the proxies: entries given inline, read from environment
// variables such as NO_PROXY, and read line by line from files or from what URLs are downloaded
// into. Every source may hold comma-separated entries.
type NoProxy struct {
	// List are entries: domains, each with those under it, .example.com for those under it alone, IPs, either of
	// them perhaps with a port, CIDRs, and "*" for everything.
	List []string `yaml:"list,omitempty" json:"list,omitempty"`
	// FromEnv names environment variables of the runtime.
	FromEnv []string `yaml:"from_env,omitempty" json:"from_env,omitempty"`
	// FromFile are files, a leading tilde being the home directory and a leading dot that of bored.Options, and http or https
	// URLs, which are downloaded as often as download at the top tells.
	FromFile []string `yaml:"from_file,omitempty" json:"from_file,omitempty"`
}
