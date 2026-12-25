package config

// API is where the REST API listens and the token its requests bear.
type API struct {
	Endpoint `yaml:",inline"`
	// Token, unless empty, is what a request must send as Authorization: Bearer TOKEN. It may only be left out where
	// this machine alone reaches the API, as by a unix socket.
	Token string `yaml:"token,omitempty" json:"token,omitempty"`
	// Endpoints names what it serves, of AllEndpoints: each is off unless it is named.
	Endpoints []string `yaml:"endpoints,omitempty" json:"endpoints,omitempty"`
}

// The endpoints of the REST API, the values of API.Endpoints.
const (
	EndpointStatus      = "status"
	EndpointConnections = "connections"
	EndpointDisconnect  = "disconnect"
	EndpointTrace       = "trace"
	EndpointLists       = "lists"
	EndpointHostsFiles  = "hosts_files"
	EndpointRefresh     = "refresh"
	EndpointReset       = "reset"
	EndpointGeoIP       = "geoip"
	EndpointServers     = "servers"
)

// AllEndpoints are the names API.Endpoints takes.
var AllEndpoints = []string{EndpointStatus, EndpointConnections, EndpointDisconnect, EndpointTrace, EndpointLists, EndpointHostsFiles, EndpointRefresh, EndpointReset, EndpointGeoIP, EndpointServers}
