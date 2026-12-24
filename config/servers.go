package config

// Server is the name of one or more proxy servers, for the hops to name.
type Server struct {
	// Name is what the hops name it by.
	Name string `yaml:"name" json:"name"`
	// URLs are those of the proxy servers it stands for, or the names of others, see Hop.
	URLs Hop `yaml:"urls" json:"urls"`
}

// ItemName is the name of s.
func (s Server) ItemName() string { return s.Name }
