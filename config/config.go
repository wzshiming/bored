package config

import (
	"bytes"
	"errors"
	"io"
	"os"

	"gopkg.in/yaml.v3"
)

// Config is the configuration of the runtime, by feature. What takes connections in, the proxies, the forwards, the TUN
// and TPROXY, names the way they go out by, and a way the servers it goes through. Whatever is named is an item of a list,
// its name under the key name. The zero Config is one that runs nothing.
type Config struct {
	// Proxies are the proxies programs are pointed at.
	Proxies []Proxy `yaml:"proxies,omitempty" json:"proxies,omitempty"`
	// Forwards are the ports that lead to one target each.
	Forwards []Forward `yaml:"forwards,omitempty" json:"forwards,omitempty"`
	// TUN captures the traffic of this machine that the system routes into a network interface.
	TUN TUN `yaml:"tun,omitempty" json:"tun,omitempty,omitzero"`
	// TPROXY captures the traffic of this machine by the packet filter of the system.
	TPROXY TPROXY `yaml:"tproxy,omitempty" json:"tproxy,omitempty,omitzero"`
	// IP is the IP families the traffic TUN and TPROXY capture uses.
	IP IP `yaml:"ip,omitempty" json:"ip,omitempty,omitzero"`
	// Ways are the chains of servers, see Way: forward_way names the one to go out by, and listen_way the one
	// at whose far end to listen.
	Ways []Way `yaml:"ways,omitempty" json:"ways,omitempty"`
	// Servers are the proxy servers the hops of the ways name, see Server.
	Servers []Server `yaml:"servers,omitempty" json:"servers,omitempty"`
	// SSHConfig loads servers from an OpenSSH client config, as ~/.ssh/config, beside Servers.
	SSHConfig SSHConfig `yaml:"ssh_config,omitempty" json:"ssh_config,omitempty,omitzero"`
	// NoProxy are the destinations that leave from this machine whatever the way, except those of the forwards, see
	// Forward.ForwardWay.
	NoProxy NoProxy `yaml:"no_proxy,omitempty" json:"no_proxy,omitzero"`
	// UDP is how the UDP TUN and TPROXY capture is carried and, once its mode is set, that of the SOCKS5 clients of the
	// proxies.
	UDP UDP `yaml:"udp,omitempty" json:"udp,omitempty,omitzero"`
	// DNS are the resolvers TUN and TPROXY answer the DNS queries they capture by, and the ways the domains they dial.
	DNS DNS `yaml:"dns,omitempty" json:"dns,omitempty,omitzero"`
	// Lists are the lists of domains and networks the routes match by name.
	Lists []List `yaml:"lists,omitempty" json:"lists,omitempty"`
	// GeoIP are the databases the routes match the country and the network of an address by.
	GeoIP GeoIP `yaml:"geoip,omitempty" json:"geoip,omitempty,omitzero"`
	// Download is how what the configuration names by URL is downloaded, unless what names it tells otherwise.
	Download Download `yaml:"download,omitempty" json:"download,omitempty,omitzero"`
	// Metrics is where the metrics are served, in the Prometheus format, at /metrics.
	Metrics Endpoint `yaml:"metrics,omitempty" json:"metrics,omitempty,omitzero"`
	// API is where the REST API is served.
	API API `yaml:"api,omitempty" json:"api,omitempty,omitzero"`
}

// Load reads the configuration in file. It refuses a key it does not know, and leaves what the values are to
// bored.Validate.
func Load(file string) (*Config, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse is Load of the text of a file.
func Parse(data []byte) (*Config, error) {
	conf := &Config{}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(conf); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if err := decoder.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("the configuration is one YAML document, not several")
	}
	return conf, nil
}
