package value

import (
	"fmt"
	"net"
	"os"
	"strings"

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
	if strings.HasPrefix(string(e.Listen), config.UnixScheme) {
		// A path that ends with a separator, or is a dot alone, is a directory.
		if path := e.Listen.Unix(); path == "" || strings.TrimLeft(path, "~.") == "" || os.IsPathSeparator(path[len(path)-1]) {
			return fmt.Errorf("%s.listen %q must name a file after %s", field, e.Listen, config.UnixScheme)
		}
		return nil
	}
	if _, _, err := net.SplitHostPort(e.Listen.String()); err != nil || e.Listen.Virtual() != "" {
		return fmt.Errorf("%s.listen %q must be host:port or %sPATH", field, e.Listen, config.UnixScheme)
	}
	if err := e.Listen.Check(); err != nil {
		return fmt.Errorf("%s.listen %w", field, err)
	}
	return nil
}
