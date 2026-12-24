// Package config is the configuration file of the runtime, as other programs read and compose it. A Config has a field for
// each section, and is written by any YAML encoder that takes the tags of gopkg.in/yaml.v3, or as JSON, which is YAML too:
//
//	conf := config.Default()
//	conf.Proxies = []config.Proxy{{Name: "office", Listen: "127.0.0.1:8080", ForwardWay: "office"}}
//	conf.Ways = []config.Way{{Name: "office", Hops: []config.Hop{{"socks5://hk.example.com:1080"}}}}
//	data, err := yaml.Marshal(conf)
//
// Default has the defaults written out, to change and to add to. A field left zero is not written, and means the default as
// well. Load and Parse read a file back, and bored.Validate checks one
// as the runtime does. The package runs nothing, and needs nothing of what does.
package config
