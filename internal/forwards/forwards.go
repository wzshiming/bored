package forwards

import (
	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
)

// Check checks f, named field, by itself; hasWay tells the ways it may name.
func Check(f config.Forward, field string, hasWay func(name string) bool) error {
	if err := value.CheckListen(field, f.Listen, f.ListenWay, hasWay); err != nil {
		return err
	}
	if err := value.CheckNamed(field+".forward_way", f.ForwardWay, "ways", hasWay); err != nil {
		return err
	}
	if err := f.Forward.Check(); err != nil {
		return config.Errorf("%s %w", config.Term(field+".forward"), err)
	}
	if f.Forward.AnyPort() {
		return config.Errorf("%s %q must have a port other than 0", config.Term(field+".forward"), f.Forward)
	}
	if channel := f.Forward.Virtual(); channel != "" {
		if f.ForwardWay != "" {
			return config.Errorf("%s is set, but %s is an in-process channel, which is dialled by none", config.Term(field+".forward_way"), config.Term(field+".forward"))
		}
		if channel == f.Listen.Virtual() {
			return config.Errorf("%s %q loops back to its own listener", config.Term(field+".forward"), f.Forward)
		}
	}
	return nil
}
