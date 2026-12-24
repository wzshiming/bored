package tproxy

import (
	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/netflow/rule"

	systproxy "github.com/wzshiming/tproxy"
)

// Plan is what a TPROXY capture takes. A change of the rules and the sets is made in the capture that runs; the
// backend, which Fingerprint tells apart, takes effect when it opens.
type Plan struct {
	key string
	// Config is the capture to open.
	Config systproxy.Config
}

// PlanOf is the plan of a TPROXY capture of c in a configuration of facts, through the backend of c.
func PlanOf(c config.TPROXY, facts capture.Facts) Plan {
	set := facts.RuleSet(value.OrDefault(c.Rules, config.Default().TPROXY.Rules), value.NetworksOf(c.Sets))
	return Plan{key: set.Key, Config: systproxy.Config{Backend: c.Backend, Rules: set.Rules, Sets: set.Sets}}
}

// Key tells two plans of captures of the same Fingerprint apart.
func (p Plan) Key() string { return p.key }

// Decide are the rules of p and their sets.
func (p Plan) Decide() ([]rule.Rule, rule.Sets) { return p.Config.Rules, p.Config.Sets }

// Fingerprint is the settings of c that a capture cannot change while it runs: a change restarts it.
func Fingerprint(c config.TPROXY) string {
	return c.Backend
}
