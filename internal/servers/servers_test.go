package servers

import (
	"slices"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/checktest"
)

func TestCheck(t *testing.T) {
	type servers = []config.Server
	checktest.Run(t, func(s servers) error { return NewSet(s, nil).Check() }, []checktest.Case[servers]{
		{Name: "empty_name", Value: servers{{Name: "", URLs: config.Hop{"socks5://a:1"}}}, WantError: "servers: the name is empty"},
		{Name: "name_with_colon", Value: servers{{Name: "a:b", URLs: config.Hop{"socks5://a:1"}}}, WantError: `servers: the name "a:b" must not contain ":", "/" or "|"`},
		{Name: "name_with_slash", Value: servers{{Name: "a/b", URLs: config.Hop{"socks5://a:1"}}}, WantError: `servers: the name "a/b" must not contain ":", "/" or "|"`},
		{Name: "name_with_bar", Value: servers{{Name: "a|b", URLs: config.Hop{"socks5://a:1"}}}, WantError: `servers: the name "a|b" must not contain ":", "/" or "|"`},
		{Name: "name_with_space", Value: servers{{Name: "a b", URLs: config.Hop{"socks5://a:1"}}}, WantError: `servers: the name "a b" must not contain whitespace`},
		{Name: "no_urls", Value: servers{{Name: "a"}}, WantError: "servers[a].urls has no proxy URL and names no server"},
		{Name: "name_twice", Value: servers{{Name: "a", URLs: config.Hop{"socks5://a:1"}}, {Name: "b", URLs: config.Hop{"a"}}, {Name: "a", URLs: config.Hop{"socks5://c:1"}}}, WantError: `servers: the name "a" is given twice`},
		{Name: "bad_url", Value: servers{{Name: "a", URLs: config.Hop{"%:x"}}}, WantError: `servers[a].urls: invalid proxy URL "%:x": parse "%:x": first path segment in URL cannot contain colon (e.g. socks5://host:1080)`},
		{Name: "unknown_in_a_server", Value: servers{{Name: "g", URLs: config.Hop{"x"}}}, WantError: `servers[g].urls: "x" is neither a proxy URL (e.g. socks5://host:1080) nor one of servers`},
		{Name: "twice", Value: servers{{Name: "a", URLs: config.Hop{"socks5://a:1"}}, {Name: "g", URLs: config.Hop{"a", "a"}}}, WantError: `servers[g].urls "a" is listed twice`},
		{Name: "loop", Value: servers{{Name: "g", URLs: config.Hop{"h"}}, {Name: "h", URLs: config.Hop{"socks5://a:1", "g"}}}, WantError: "servers[g] leads back round a loop of servers: g → h → g"},
		{Name: "self", Value: servers{{Name: "g", URLs: config.Hop{"g"}}}, WantError: "servers[g] leads back round a loop of servers: g → g"},
		// A server named by two that one names is no loop.
		{Name: "diamond", Value: servers{{Name: "a", URLs: config.Hop{"b", "c"}}, {Name: "b", URLs: config.Hop{"d"}}, {Name: "c", URLs: config.Hop{"d"}}, {Name: "d", URLs: config.Hop{"socks5://d:1"}}}},
	})
}

// The servers are listed by the section they are of, without what they stand for; one of servers takes the place of that of
// the SSH config with its name.
func TestList(t *testing.T) {
	configured := []config.Server{{Name: "z", URLs: config.Hop{"socks5://user:secret@z:1"}}, {Name: "a", URLs: config.Hop{"z"}}}
	all := NewSet(configured, []config.Server{{Name: "z", URLs: config.Hop{"ssh://z:22"}}, {Name: "c", URLs: config.Hop{"ssh://c:22"}}, {Name: "b", URLs: config.Hop{"ssh://b:22"}}}).Servers()
	want := []Listed{{"z", "servers"}, {"a", "servers"}, {"c", "ssh_config"}, {"b", "ssh_config"}}
	if got := List(all, len(configured)); !slices.Equal(got, want) {
		t.Fatalf("List = %+v, want %+v", got, want)
	}
	if got := List(nil, 0); got == nil || len(got) != 0 {
		t.Fatalf("List of none = %#v, want one that is empty", got)
	}
}
