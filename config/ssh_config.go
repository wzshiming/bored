package config

// SSHConfig loads servers from an OpenSSH client config, as ~/.ssh/config: each Host it names without a pattern is a
// server of that name, which ssh://user@hostname:port reaches with the identity files it gives, see Hop. One of
// servers with the same name takes its place.
//
//	ssh_config:
//	  enabled: true
//	  file: ~/.ssh/config       # the default
//
// Of its keywords, Host, HostName, User, Port, IdentityFile and Include are read, as ssh reads them: the first value
// of a keyword that a matching Host block gives is taken, Host * included. Without IdentityFile, the keys ssh tries
// by default that exist are. Match blocks and the other keywords, ProxyJump among them, are left out; a key with a
// passphrase cannot be used.
type SSHConfig struct {
	// Enabled loads the servers.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// File is the config to load; empty means ~/.ssh/config. A leading tilde is the home directory, and a relative
	// path is under ~/.ssh.
	File string `yaml:"file,omitempty" json:"file,omitempty"`
}
