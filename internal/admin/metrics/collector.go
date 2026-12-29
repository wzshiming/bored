package metrics

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type collector struct {
	registry *Registry
	// wanted tells whether a metric whose name begins with a prefix, that of a level, is asked for; nil for all.
	wanted func(prefix string) bool
}

func (c *collector) wants(prefix string) bool { return c.wanted == nil || c.wanted(prefix) }

type counterDescs struct {
	bytes         *prometheus.Desc
	bandwidth     *prometheus.Desc
	peakBandwidth *prometheus.Desc
	lastTransfer  *prometheus.Desc
	connections   *prometheus.Desc
	active        *prometheus.Desc
	dials         *prometheus.Desc
	dialFailures  *prometheus.Desc
	dialDuration  *prometheus.Desc
	lastDial      *prometheus.Desc
	lastActivity  *prometheus.Desc
}

var (
	ruleDescs   = newCounterDescs("rule", []string{"rule"})
	hopDescs    = newCounterDescs("hop", []string{"rule", "way", "hop", "url"})
	targetDescs = newCounterDescs("target", []string{"rule", "network", "target", "via"})
	// The route label is the path of a route, see SetRoute.
	routeDescs = newCounterDescs("route", []string{"rule", "route"})
	hopInfo    = prometheus.NewDesc("bored_hop_info", "Proxy URL and parent hop for each configured hop.",
		[]string{"rule", "way", "hop", "url", "parent"}, nil)
	targetInfo = prometheus.NewDesc("bored_target_info", "Host name a DNS reply through the capture last answered with the address of the target, for each target with one.",
		[]string{"rule", "network", "target", "via", "host"}, nil)
	targetsEvicted = prometheus.NewDesc("bored_rule_targets_evicted_total", "Total number of targets evicted from the rule.",
		[]string{"rule"}, nil)
	resetTimestamp = prometheus.NewDesc("bored_stats_reset_timestamp_seconds", "Unix timestamp of the last statistics reset or registry creation.", nil, nil)
)

// NewCollector exposes the statistics of r as Prometheus metrics.
func NewCollector(r *Registry) prometheus.Collector {
	return &collector{registry: r}
}

// NewHandler serves the metrics of r and of others, with the Go runtime and process metrics, in the Prometheus format.
// Those a query names by name[] alone are served to it, and of the hops, the targets and the routes, which may be very
// many, only the levels it names one of are collected.
func NewHandler(r *Registry, others ...prometheus.Collector) http.Handler {
	rest := prometheus.NewRegistry()
	rest.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	rest.MustRegister(others...)
	handler := func(c *collector) http.Handler {
		reg := prometheus.NewRegistry()
		reg.MustRegister(c)
		return promhttp.HandlerFor(prometheus.Gatherers{reg, rest}, promhttp.HandlerOpts{})
	}
	whole := handler(&collector{registry: r})
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		names := request.URL.Query()["name[]"]
		if len(names) == 0 {
			whole.ServeHTTP(w, request)
			return
		}
		handler(&collector{registry: r, wanted: func(prefix string) bool {
			return slices.ContainsFunc(names, func(name string) bool { return strings.HasPrefix(name, prefix) })
		}}).ServeHTTP(w, request)
	})
}

func newCounterDescs(level string, labels []string) counterDescs {
	prefix := "bored_" + level + "_"
	return counterDescs{
		bytes: prometheus.NewDesc(prefix+"bytes_total", "Total number of bytes transferred in each direction.",
			append(labels, "direction"), nil),
		bandwidth: prometheus.NewDesc(prefix+"bandwidth_bytes_per_second", "Bytes transferred per second in the last completed sampling window.",
			append(labels, "direction"), nil),
		peakBandwidth: prometheus.NewDesc(prefix+"peak_bandwidth_bytes_per_second", "Highest bytes per second observed in a completed sampling window since the last reset.",
			append(labels, "direction"), nil),
		lastTransfer: prometheus.NewDesc(prefix+"last_transfer_timestamp_seconds", "Unix timestamp of the last byte transferred in each direction.",
			append(labels, "direction"), nil),
		connections:  prometheus.NewDesc(prefix+"connections_total", "Total number of established connections.", labels, nil),
		active:       prometheus.NewDesc(prefix+"active_connections", "Number of currently active connections.", labels, nil),
		dials:        prometheus.NewDesc(prefix+"dials_total", "Total number of dial attempts.", labels, nil),
		dialFailures: prometheus.NewDesc(prefix+"dial_failures_total", "Total number of failed dial attempts.", labels, nil),
		dialDuration: prometheus.NewDesc(prefix+"dial_duration_seconds", "Duration of successful dials in seconds.", labels, nil),
		lastDial:     prometheus.NewDesc(prefix+"last_dial_duration_seconds", "Duration of the last successful dial in seconds.", labels, nil),
		lastActivity: prometheus.NewDesc(prefix+"last_activity_timestamp_seconds", "Unix timestamp of the last connection or dial activity.", labels, nil),
	}
}

func (c *collector) Describe(ch chan<- *prometheus.Desc) {
	for _, descs := range []counterDescs{ruleDescs, hopDescs, targetDescs, routeDescs} {
		for _, desc := range []*prometheus.Desc{
			descs.bytes, descs.bandwidth, descs.peakBandwidth, descs.lastTransfer, descs.connections, descs.active, descs.dials,
			descs.dialFailures, descs.dialDuration, descs.lastDial, descs.lastActivity,
		} {
			ch <- desc
		}
	}
	ch <- hopInfo
	ch <- targetInfo
	ch <- targetsEvicted
	ch <- resetTimestamp
}

func (c *collector) Collect(ch chan<- prometheus.Metric) {
	c.registry.mu.RLock()
	defer c.registry.mu.RUnlock()
	hops, targets, routes := c.wants("bored_hop_"), c.wants("bored_target_"), c.wants("bored_route_")
	ch <- prometheus.MustNewConstMetric(resetTimestamp, prometheus.GaugeValue,
		float64(c.registry.since.UnixNano())/float64(time.Second))
	for _, name := range c.registry.order {
		rule := c.registry.rules[name]
		ruleDescs.collect(ch, rule.count, name)
		ch <- prometheus.MustNewConstMetric(targetsEvicted, prometheus.CounterValue, float64(rule.targetsEvicted), name)
		if hops {
			for _, role := range []Role{Listen, Forward} {
				collectWay(ch, name, role, rule.ways[role])
			}
		}
		if targets {
			for key, target := range rule.targets {
				targetDescs.collect(ch, target.counter, name, key.network, key.address, key.via)
				if host := target.name(&c.registry.hosts, key.address); host != "" {
					ch <- prometheus.MustNewConstMetric(targetInfo, prometheus.GaugeValue, 1, name, key.network, key.address, key.via, host)
				}
			}
		}
		if routes {
			for path, count := range rule.routes {
				routeDescs.collect(ch, count, name, path)
			}
		}
	}
}

// collectWay sends the series of each hop of way, the role way of the rule named rule, once per redacted URL.
func collectWay(ch chan<- prometheus.Metric, rule string, role Role, way []hop) {
	for index, hop := range way {
		parent := "local"
		if hop.parent >= 0 {
			parent = strconv.Itoa(hop.parent)
		}
		seen := make(map[string]bool, len(hop.urls))
		for _, entry := range hop.urls {
			if seen[entry.url] {
				continue
			}
			seen[entry.url] = true
			labels := []string{rule, role.String(), strconv.Itoa(index), entry.url}
			hopDescs.collect(ch, entry.count, labels...)
			ch <- prometheus.MustNewConstMetric(hopInfo, prometheus.GaugeValue, 1, append(labels, parent)...)
		}
	}
}

func (d counterDescs) collect(ch chan<- prometheus.Metric, count *counter, labels ...string) {
	count.mu.Lock()
	dials, failures := count.dials.Load(), count.dialFailures.Load()
	latency, latencySum := count.lastLatency.Load(), count.latencySum.Load()
	lastDial := count.lastDial.Load()
	count.mu.Unlock()
	for _, direction := range []struct {
		name  string
		bytes int64
		rate  int64
		peak  int64
		last  int64
	}{
		{name: "up", bytes: count.up.Load(), rate: count.rateUp.Load(), peak: count.peakUp.Load(), last: count.lastUp.Load()},
		{name: "down", bytes: count.down.Load(), rate: count.rateDown.Load(), peak: count.peakDown.Load(), last: count.lastDown.Load()},
	} {
		values := append(labels, direction.name)
		ch <- prometheus.MustNewConstMetric(d.bytes, prometheus.CounterValue, float64(direction.bytes), values...)
		ch <- prometheus.MustNewConstMetric(d.bandwidth, prometheus.GaugeValue, float64(direction.rate), values...)
		ch <- prometheus.MustNewConstMetric(d.peakBandwidth, prometheus.GaugeValue, float64(direction.peak), values...)
		if direction.last != 0 {
			ch <- prometheus.MustNewConstMetric(d.lastTransfer, prometheus.GaugeValue, float64(direction.last)/float64(time.Second), values...)
		}
	}
	ch <- prometheus.MustNewConstMetric(d.connections, prometheus.CounterValue, float64(count.total.Load()), labels...)
	ch <- prometheus.MustNewConstMetric(d.active, prometheus.GaugeValue, float64(count.active.Load()), labels...)
	ch <- prometheus.MustNewConstMetric(d.dials, prometheus.CounterValue, float64(dials), labels...)
	ch <- prometheus.MustNewConstMetric(d.dialFailures, prometheus.CounterValue, float64(failures), labels...)
	ch <- prometheus.MustNewConstSummary(d.dialDuration, uint64(dials-failures), float64(latencySum)/float64(time.Second), nil, labels...)
	if lastDial != 0 {
		ch <- prometheus.MustNewConstMetric(d.lastDial, prometheus.GaugeValue, float64(latency)/float64(time.Second), labels...)
	}
	if lastActive := count.lastActive.Load(); lastActive != 0 {
		ch <- prometheus.MustNewConstMetric(d.lastActivity, prometheus.GaugeValue, float64(lastActive)/float64(time.Second), labels...)
	}
}
