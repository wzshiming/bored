package value

import (
	"fmt"
	"net"

	"github.com/wzshiming/bored/config"
)

// CheckEndpoint checks e, named field.
func CheckEndpoint(e config.Endpoint, field string) error {
	if e.Listen == "" {
		if e.Enabled != nil && *e.Enabled {
			return fmt.Errorf("%s.enabled is true, but %s.listen is not set", field, field)
		}
		return nil
	}
	if _, _, err := net.SplitHostPort(e.Listen.String()); err != nil || e.Listen.Virtual() != "" {
		return fmt.Errorf("%s.listen %q must be host:port", field, e.Listen)
	}
	if err := e.Listen.Check(); err != nil {
		return fmt.Errorf("%s.listen %w", field, err)
	}
	return nil
}
