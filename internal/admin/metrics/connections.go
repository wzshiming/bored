package metrics

// RuleConnection is a live connection and the name of its rule, what carries it: a proxy, a forward, tun or tproxy.
type RuleConnection struct {
	Rule string `json:"rule"`
	Connection
}

// Connections are the live connections of every rule, in their order, or those of the rule called only alone unless it is
// empty; never nil.
func (r *Registry) Connections(only string) []RuleConnection {
	r.resolveProcesses()
	r.mu.RLock()
	live := make(map[string][]liveConn)
	for _, entry := range r.live {
		live[entry.rule.name] = append(live[entry.rule.name], *entry)
	}
	order := r.order
	r.mu.RUnlock()
	connections := []RuleConnection{}
	for _, name := range order {
		if only != "" && name != only {
			continue
		}
		for _, connection := range snapshotConnections(live[name]) {
			connections = append(connections, RuleConnection{Rule: name, Connection: connection})
		}
	}
	return connections
}
