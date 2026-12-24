package config

// NetworkSet is a set of networks that the rules of TUN and TPROXY match by its name.
type NetworkSet struct {
	// Name is what the rules name after "@".
	Name string `yaml:"name" json:"name"`
	// Networks are its IPs and CIDRs.
	Networks []string `yaml:"networks" json:"networks"`
}

// ItemName is the name of s.
func (s NetworkSet) ItemName() string { return s.Name }
