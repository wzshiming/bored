package metrics

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/lib/entry"
)

// The state of the rules and of the configuration is served beside the traffic.
func TestStateCollector(t *testing.T) {
	refused, taken := false, time.Time{}
	handler := NewHandler(NewRegistry(), NewStateCollector(State{
		Rules: func() []entry.Rule {
			return []entry.Rule{
				{Name: "web", Address: "0.0.0.0:1099", Target: "192.0.2.1:80", Running: true},
				{Name: "tun", Kind: entry.KindTUN, Tun: "utun9"},
			}
		},
		Reload: func() (bool, time.Time) { return refused, taken },
	}))
	scrape := func() string {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest("GET", "/metrics", nil))
		return response.Body.String()
	}
	body := scrape()
	for _, line := range []string{
		`jumpway_rule_running{rule="web"} 1`,
		`jumpway_rule_running{rule="tun"} 0`,
		`jumpway_rule_info{address="127.0.0.1:1099",rule="web",target="192.0.2.1:80",tproxy="",tun=""} 1`,
		`jumpway_rule_info{address="",rule="tun",target="",tproxy="",tun="utun9"} 1`,
		`jumpway_config_last_reload_successful 1`,
	} {
		if !strings.Contains(body, line+"\n") {
			t.Errorf("the metrics lack %s", line)
		}
	}
	if strings.Contains(body, "jumpway_config_last_reload_success_timestamp_seconds") {
		t.Error("a configuration was taken before the first was")
	}
	refused, taken = true, time.Unix(1, 5e8)
	body = scrape()
	for _, line := range []string{"jumpway_config_last_reload_successful 0", "jumpway_config_last_reload_success_timestamp_seconds 1.5"} {
		if !strings.Contains(body, line+"\n") {
			t.Errorf("the metrics lack %s", line)
		}
	}
}
