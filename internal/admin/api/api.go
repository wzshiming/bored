package api

import (
	"fmt"
	"slices"
	"strings"

	"github.com/wzshiming/bored/config"
)

// Key tells c apart from another that is served otherwise, wherever that is.
func Key(c config.API) string {
	return fmt.Sprintf("%q", []any{c.Token, c.Endpoints})
}

// CheckEndpoints checks that each of the endpoints c names is one, whether the API is served or not.
func CheckEndpoints(c config.API) error {
	for i, name := range c.Endpoints {
		if !slices.Contains(config.AllEndpoints, name) {
			return fmt.Errorf("admin.api.endpoints[%d] %q is not an endpoint, which are %s", i, name, strings.Join(config.AllEndpoints, ", "))
		}
	}
	return nil
}

// CheckAccess checks that c, once it is served at the address it listens on, serves something, and asks for a token
// where other machines may reach it.
func CheckAccess(c config.API) error {
	if !c.IsEnabled() {
		return nil
	}
	if len(c.Endpoints) == 0 {
		return fmt.Errorf("admin.api.endpoints names nothing to serve, of %s", strings.Join(config.AllEndpoints, ", "))
	}
	// The permissions of a unix socket keep the other users out.
	if c.Token == "" && !c.Listen.Loopback() {
		return fmt.Errorf("admin.api.token is required to listen on %s, which other machines may reach", c.Listen)
	}
	return nil
}
