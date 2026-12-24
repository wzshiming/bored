package metrics

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/wzshiming/bored/internal/lib/entry"
)

var (
	ruleRunning = prometheus.NewDesc("jumpway_rule_running", "Whether the rule, a proxy, a forward, tun or tproxy, listens or captures, 1, or fails to, 0.", []string{"rule"}, nil)
	ruleInfo    = prometheus.NewDesc("jumpway_rule_info", "Address the rule listens on, the target of a forward and, while they are up, the interface of the TUN and the backend of the TPROXY capture.",
		[]string{"rule", "address", "target", "tun", "tproxy"}, nil)
	reloadSuccessful = prometheus.NewDesc("jumpway_config_last_reload_successful", "Whether the last configuration was valid and taken, 1, or refused, 0, which leaves the one before running.", nil, nil)
	reloadTimestamp  = prometheus.NewDesc("jumpway_config_last_reload_success_timestamp_seconds", "Unix timestamp of the last configuration taken.", nil, nil)
)

// State is what the runtime tells of itself, each function called at every scrape.
type State struct {
	// Rules are the states of the rules.
	Rules func() []entry.Rule
	// Reload tells whether the last configuration was refused, and when the last one was taken, zero before the first.
	Reload func() (refused bool, taken time.Time)
}

// NewStateCollector exposes the state of the rules and of the configuration as Prometheus metrics.
func NewStateCollector(state State) prometheus.Collector { return stateCollector{state} }

type stateCollector struct{ state State }

func (stateCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, desc := range []*prometheus.Desc{ruleRunning, ruleInfo, reloadSuccessful, reloadTimestamp} {
		ch <- desc
	}
}

func (c stateCollector) Collect(ch chan<- prometheus.Metric) {
	gauge := func(desc *prometheus.Desc, value float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, value, labels...)
	}
	truth := func(b bool) float64 {
		if b {
			return 1
		}
		return 0
	}
	for _, rule := range c.state.Rules() {
		gauge(ruleRunning, truth(rule.Running), rule.Name)
		gauge(ruleInfo, 1, rule.Name, rule.DisplayAddress(), rule.Target, rule.Tun, rule.TProxy)
	}
	refused, taken := c.state.Reload()
	gauge(reloadSuccessful, truth(!refused))
	if !taken.IsZero() {
		gauge(reloadTimestamp, float64(taken.UnixNano())/float64(time.Second))
	}
}
