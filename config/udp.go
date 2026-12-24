package config

// UDP is how UDP is carried through a way; every empty field means the default behaviour.
type UDP struct {
	// Mode is where UDP goes: proxy (through the way, the default), direct (from this machine) or block.
	Mode string `yaml:"mode,omitempty" json:"mode,omitempty"`
	// NAT is full-cone (one socket per client session) or symmetric (one connection per destination); empty picks
	// automatically.
	NAT string `yaml:"nat,omitempty" json:"nat,omitempty"`
	// Idle is how long without datagrams a session or destination connection lasts; 0 means a minute.
	Idle Duration `yaml:"idle,omitempty" json:"idle,omitempty,omitzero"`
}

// UDP modes, the values of UDP.Mode.
const (
	UDPModeProxy  = "proxy"
	UDPModeDirect = "direct"
	UDPModeBlock  = "block"
)

// UDP NAT behaviours, the values of UDP.NAT.
const (
	UDPNATFullCone  = "full-cone"
	UDPNATSymmetric = "symmetric"
)
