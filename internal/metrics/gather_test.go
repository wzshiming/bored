package metrics

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// statistics are what the Prometheus metrics of a registry tell of each rule, by name, with its live connections.
type statistics struct{ Rules []ruleStatistics }

type ruleStatistics struct {
	Name            string
	Stats           Stats
	Listen, Forward []hopStatistics
	Targets         []targetStatistics
	Routes          []routeStatistics
	Connections     []Connection
}

// hopStatistics are those of the hop at Index of a way, dialed through the one at ParentIndex, -1 for this machine.
type hopStatistics struct {
	Index, ParentIndex int
	URLs               []urlStatistics
}

type urlStatistics struct {
	URL   string
	Stats Stats
}

type targetStatistics struct {
	Network, Address, Via string
	// Host is empty without a jumpway_target_info.
	Host  string
	Stats Stats
}

type routeStatistics struct {
	Path  string
	Stats Stats
}

// gather reads the statistics of registry as a scrape does, and its connections as the REST API does.
func gather(test testing.TB, registry *Registry) statistics {
	test.Helper()
	gatherer := prometheus.NewPedanticRegistry()
	gatherer.MustRegister(NewCollector(registry))
	families, err := gatherer.Gather()
	if err != nil {
		test.Errorf("gather: %v", err)
	}
	var all statistics
	for _, family := range families {
		level, name, _ := strings.Cut(strings.TrimPrefix(family.GetName(), "jumpway_"), "_")
		for _, metric := range family.GetMetric() {
			labels := map[string]string{}
			for _, label := range metric.GetLabel() {
				labels[label.GetName()] = label.GetValue()
			}
			if labels["rule"] == "" {
				continue
			}
			rule := all.rule(labels["rule"])
			if family.GetName() == "jumpway_hop_info" {
				hop := rule.hop(labels["way"], labels["hop"])
				if parent, err := strconv.Atoi(labels["parent"]); err == nil {
					hop.ParentIndex = parent
				}
				continue
			}
			if family.GetName() == "jumpway_target_info" {
				rule.target(labels).Host = labels["host"]
				continue
			}
			stats := rule.stats(level, labels)
			value := metric.GetCounter().GetValue() + metric.GetGauge().GetValue()
			ways := func(up, down *int64) {
				if labels["direction"] == "up" {
					*up = int64(value)
				} else {
					*down = int64(value)
				}
			}
			at := time.Unix(0, int64(value*float64(time.Second))).UTC().Format(time.RFC3339Nano)
			switch name {
			case "bytes_total":
				ways(&stats.Up, &stats.Down)
			case "bandwidth_bytes_per_second":
				ways(&stats.RateUp, &stats.RateDown)
			case "peak_bandwidth_bytes_per_second":
				ways(&stats.PeakRateUp, &stats.PeakRateDown)
			case "connections_total":
				stats.Total = int64(value)
			case "active_connections":
				stats.Active = int64(value)
			case "dials_total":
				stats.Dials = int64(value)
			case "dial_failures_total":
				stats.DialFailures = int64(value)
			case "last_dial_duration_seconds":
				stats.LatencyMs = value * 1000
			case "dial_duration_seconds":
				if summary := metric.GetSummary(); summary.GetSampleCount() != 0 {
					stats.AvgLatencyMs = summary.GetSampleSum() / float64(summary.GetSampleCount()) * 1000
				}
			case "last_activity_timestamp_seconds":
				stats.LastActive = at
			case "last_transfer_timestamp_seconds":
				if labels["direction"] == "up" {
					stats.LastUp = at
				} else {
					stats.LastDown = at
				}
			}
		}
	}
	for _, connection := range registry.Connections("") {
		rule := all.rule(connection.Rule)
		rule.Connections = append(rule.Connections, connection.Connection)
	}
	return all
}

// rule is the rule called name, added unless known.
func (s *statistics) rule(name string) *ruleStatistics {
	for i := range s.Rules {
		if s.Rules[i].Name == name {
			return &s.Rules[i]
		}
	}
	s.Rules = append(s.Rules, ruleStatistics{Name: name})
	return &s.Rules[len(s.Rules)-1]
}

// hop is the hop at index of way, listen or forward, added with those before it unless known.
func (r *ruleStatistics) hop(way, index string) *hopStatistics {
	hops := &r.Forward
	if way == "listen" {
		hops = &r.Listen
	}
	at, _ := strconv.Atoi(index)
	for len(*hops) <= at {
		*hops = append(*hops, hopStatistics{Index: len(*hops), ParentIndex: -1})
	}
	return &(*hops)[at]
}

// target is the target that labels tell, added unless known.
func (r *ruleStatistics) target(labels map[string]string) *targetStatistics {
	at := slices.IndexFunc(r.Targets, func(target targetStatistics) bool {
		return target.Network == labels["network"] && target.Address == labels["target"] && target.Via == labels["via"]
	})
	if at < 0 {
		at = len(r.Targets)
		r.Targets = append(r.Targets, targetStatistics{Network: labels["network"], Address: labels["target"], Via: labels["via"]})
	}
	return &r.Targets[at]
}

// stats are those of the rule, or of the hop, target or route that labels tell, as level has it, added unless known.
func (r *ruleStatistics) stats(level string, labels map[string]string) *Stats {
	switch level {
	case "hop":
		hop := r.hop(labels["way"], labels["hop"])
		at := slices.IndexFunc(hop.URLs, func(url urlStatistics) bool { return url.URL == labels["url"] })
		if at < 0 {
			at = len(hop.URLs)
			hop.URLs = append(hop.URLs, urlStatistics{URL: labels["url"]})
		}
		return &hop.URLs[at].Stats
	case "target":
		return &r.target(labels).Stats
	case "route":
		at := slices.IndexFunc(r.Routes, func(route routeStatistics) bool { return route.Path == labels["route"] })
		if at < 0 {
			at = len(r.Routes)
			r.Routes = append(r.Routes, routeStatistics{Path: labels["route"]})
		}
		return &r.Routes[at].Stats
	}
	return &r.Stats
}
