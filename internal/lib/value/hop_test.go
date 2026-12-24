package value

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/checktest"

	bridgeconfig "github.com/wzshiming/bridge/config"
	"gopkg.in/yaml.v3"
)

// A hop is a list of URLs and names, of one as of more, in YAML and in JSON, and a "|" in one separates nothing.
func TestHopText(t *testing.T) {
	type through struct {
		Hops []config.Hop `yaml:"hops,omitempty" json:"hops,omitempty"`
	}
	const piped = "cmd:sh -c 'nc %h %p | tee log'"
	checktest.Text(t, through{Hops: []config.Hop{{piped}, {"socks5://a:1", "hk"}}},
		"hops:\n    - - cmd:sh -c 'nc %h %p | tee log'\n    - - socks5://a:1\n      - hk\n",
		`{"hops":[["cmd:sh -c 'nc %h %p | tee log'"],["socks5://a:1","hk"]]}`)
	checktest.Text(t, through{}, "{}\n", "{}")

	var way through
	if err := json.Unmarshal([]byte(`{"hops":[["hk"],["jp","sg"]]}`), &way); err != nil || !reflect.DeepEqual(way.Hops, []config.Hop{{"hk"}, {"jp", "sg"}}) {
		t.Errorf("read from JSON = %v, %v", way.Hops, err)
	}
	for _, bad := range []string{"hops: [{lb: [hk]}]", "hops: [[[hk]]]", "hops: hk", "hops: [hk]", "hops:\n- [a]\n- {lb: [hk]}"} {
		if err := yaml.Unmarshal([]byte(bad), &way); err == nil {
			t.Errorf("YAML %q was read as a way", bad)
		}
	}
	for _, bad := range []string{`{"hops":["hk"]}`, `{"hops":[{"lb":["hk"]}]}`} {
		if err := json.Unmarshal([]byte(bad), &way); err == nil {
			t.Errorf("JSON %s was read as a way", bad)
		}
	}
}

func TestNodes(t *testing.T) {
	got := Nodes([]config.Hop{{"socks5://a:1"}, {"socks5://b:1", "socks5://c:1"}})
	if want := []bridgeconfig.Node{{LB: []string{"socks5://a:1"}}, {LB: []string{"socks5://b:1", "socks5://c:1"}}}; !reflect.DeepEqual(got, want) {
		t.Errorf("Nodes() = %v, want %v", got, want)
	}
}
