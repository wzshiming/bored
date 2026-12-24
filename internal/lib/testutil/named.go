package testutil

import (
	"reflect"
	"slices"
)

// named is value.Named, which this package does not import.
type named interface{ ItemName() string }

// Named is item, a struct with a field Name, called name.
func Named[T named](name string, item T) T {
	reflect.ValueOf(&item).Elem().FieldByName("Name").SetString(name)
	return item
}

// Put has the one of items called name be item, called so, in its place or else after them.
func Put[T named](items *[]T, name string, item T) {
	item = Named(name, item)
	if i := slices.IndexFunc(*items, func(other T) bool { return other.ItemName() == name }); i != -1 {
		*items = slices.Clone(*items)
		(*items)[i] = item
		return
	}
	*items = append(slices.Clone(*items), item)
}

// Drop takes the one called name out of items.
func Drop[T named](items *[]T, name string) {
	*items = slices.DeleteFunc(slices.Clone(*items), func(item T) bool { return item.ItemName() == name })
}
