package udp

import (
	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
)

// Check checks c, named field.
func Check(c config.UDP, field string) error {
	if err := value.CheckEnum(field+".mode", c.Mode, "", config.UDPModeProxy, config.UDPModeDirect, config.UDPModeBlock); err != nil {
		return err
	}
	if err := value.CheckEnum(field+".nat", c.NAT, "", config.UDPNATFullCone, config.UDPNATSymmetric); err != nil {
		return err
	}
	return value.CheckDuration(field+".idle", c.Idle)
}
