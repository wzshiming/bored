package value

import (
	"cmp"
	"iter"
	"maps"
	"slices"
	"strings"

	"github.com/wzshiming/bored/config"
)

// CheckNamed fails when name, the value of field, is neither empty nor one of section, which has tells.
func CheckNamed(field, name, section string, has func(name string) bool) error {
	if name != "" && !has(name) {
		return config.Errorf("%s %q is not one of %s", config.Term(field), name, config.Term(section))
	}
	return nil
}

// CheckListen checks where what is named field listens: at listen, on this machine or, with way, at the far
// end of the way of that name. hasWay tells the ways it may name.
func CheckListen(field string, listen config.Address, way string, hasWay func(name string) bool) error {
	if err := listen.Check(); err != nil {
		return config.Errorf("%s %w", config.Term(field+".listen"), err)
	}
	if listen.Virtual() != "" && way != "" {
		return config.Errorf("%s is set, but %s is an in-process channel, of this machine", config.Term(field+".listen_way"), config.Term(field+".listen"))
	}
	return CheckNamed(field+".listen_way", way, "ways", hasWay)
}

// CheckName checks name, a key of section.
func CheckName(section, name string) error {
	if name == "" || strings.TrimSpace(name) != name {
		return config.Errorf("%s: the name %q must not be empty, nor start or end with whitespace", config.Term(section), name)
	}
	if strings.Contains(name, "/") {
		return config.Errorf("%s: the name %q must not contain \"/\"", config.Term(section), name)
	}
	return nil
}

// OrDefault is list, or defaults when list is empty.
func OrDefault(list, defaults []string) []string {
	if len(list) == 0 {
		return defaults
	}
	return list
}

// Sorted are the entries of m by their keys, in order, so that the first problem is the same each time.
func Sorted[K cmp.Ordered, V any](m map[K]V) iter.Seq2[K, V] {
	return func(yield func(K, V) bool) {
		for _, key := range slices.Sorted(maps.Keys(m)) {
			if !yield(key, m[key]) {
				return
			}
		}
	}
}

// CheckDuration fails when d, the value of field, is negative, which a file cannot have it be, but a program can.
func CheckDuration(field string, d config.Duration) error {
	if d < 0 {
		return config.Errorf("%s %s is negative", config.Term(field), d)
	}
	return nil
}

// CheckEnum fails when value, the value of field, is none of allowed; "" is among them when the field may be unset.
func CheckEnum(field, value string, allowed ...string) error {
	if slices.Contains(allowed, value) {
		return nil
	}
	return config.Errorf("%s %q is unknown", config.Term(field), value)
}

// FindLoop returns the names from name on that lead back to one of them, by what next tells each leads to; nil when
// none do.
func FindLoop(name string, next func(string) []string) []string {
	clear := map[string]bool{}
	var walk func(name string, path []string) []string
	walk = func(name string, path []string) []string {
		if i := slices.Index(path, name); i != -1 {
			return append(slices.Clone(path[i:]), name)
		}
		if clear[name] {
			return nil
		}
		path = append(path, name)
		for _, to := range next(name) {
			if loop := walk(to, path); loop != nil {
				return loop
			}
		}
		clear[name] = true
		return nil
	}
	return walk(name, nil)
}
