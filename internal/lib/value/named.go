package value

import (
	"github.com/wzshiming/bored/config"
)

// Named is an item of a list of the configuration that is told apart, and named elsewhere, by its key name.
type Named interface {
	// ItemName is the name of the item.
	ItemName() string
}

// Find is the one of items called name.
func Find[T Named](items []T, name string) (T, bool) {
	for _, item := range items {
		if item.ItemName() == name {
			return item, true
		}
	}
	var none T
	return none, false
}

// Get is the one of items called name, zero without any.
func Get[T Named](items []T, name string) T {
	item, _ := Find(items, name)
	return item
}

// Names are the names of items, in their order.
func Names[T Named](items []T) []string {
	names := make([]string, len(items))
	for i, item := range items {
		names[i] = item.ItemName()
	}
	return names
}

// Index are items by their names, for what finds more than a few of them.
func Index[T Named](items []T) map[string]T {
	index := make(map[string]T, len(items))
	for _, item := range items {
		index[item.ItemName()] = item
	}
	return index
}

// Has returns what tells whether one of items has a name.
func Has[T Named](items []T) func(name string) bool {
	names := make(map[string]bool, len(items))
	for _, item := range items {
		names[item.ItemName()] = true
	}
	return func(name string) bool { return names[name] }
}

// Item is the one of the list section called name, as the errors name it: ways[office].
func Item(section, name string) string { return section + "[" + name + "]" }

// CheckNames checks the names of items, those of the list section: check, which tells of the section itself, passes each,
// and no two are the same.
func CheckNames[T Named](section string, items []T, check func(section, name string) error) error {
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		name := item.ItemName()
		if err := check(section, name); err != nil {
			return err
		}
		if seen[name] {
			return config.Errorf("%s: the name %q is given twice", config.Term(section), name)
		}
		seen[name] = true
	}
	return nil
}

// NetworksOf are the networks of sets by their names.
func NetworksOf(sets []config.NetworkSet) map[string][]string {
	if len(sets) == 0 {
		return nil
	}
	byName := make(map[string][]string, len(sets))
	for _, set := range sets {
		byName[set.Name] = set.Networks
	}
	return byName
}
