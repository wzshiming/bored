package value

import (
	"net"
	"os"
	"strings"

	"github.com/wzshiming/bored/config"
)

// CheckEndpoint checks e, named field.
func CheckEndpoint(e config.Endpoint, field string) error {
	if e.Listen == "" {
		if e.Enabled != nil && *e.Enabled {
			return config.Errorf("%s is true, but %s is not set", config.Term(field+".enabled"), config.Term(field+".listen"))
		}
		return nil
	}
	if strings.HasPrefix(string(e.Listen), config.UnixScheme) {
		// A path that ends with a separator, or is a dot alone, is a directory.
		if path := e.Listen.Unix(); path == "" || strings.TrimLeft(path, "~.") == "" || os.IsPathSeparator(path[len(path)-1]) {
			return config.Errorf("%s %q must name a file after %s", config.Term(field+".listen"), e.Listen, config.UnixScheme)
		}
		return nil
	}
	if _, _, err := net.SplitHostPort(e.Listen.String()); err != nil || e.Listen.Virtual() != "" {
		return config.Errorf("%s %q must be host:port or %sPATH", config.Term(field+".listen"), e.Listen, config.UnixScheme)
	}
	if err := e.Listen.Check(); err != nil {
		return config.Errorf("%s %w", config.Term(field+".listen"), err)
	}
	return nil
}
