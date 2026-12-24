package tproxy

import (
	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/value"
)

// Check checks c, named field: the backend, and its rules, or the defaults, as tproxy parses them, which name its sets.
func Check(c config.TPROXY, field string) error {
	if err := value.CheckEnum(field+".backend", c.Backend, "", config.BackendPF, config.BackendIPTables, config.BackendNFTables, config.BackendWinDivert); err != nil {
		return err
	}
	return capture.CheckRules(field, c.Rules, c.Sets, config.Default().TPROXY.Rules)
}
