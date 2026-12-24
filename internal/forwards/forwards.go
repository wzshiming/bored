package forwards

import (
	"fmt"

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
		return fmt.Errorf("%s.forward %w", field, err)
	}
	if f.Forward.AnyPort() {
		return fmt.Errorf("%s.forward %q must have a port other than 0", field, f.Forward)
	}
	if channel := f.Forward.Virtual(); channel != "" {
		if f.ForwardWay != "" {
			return fmt.Errorf("%s.forward_way is set, but %s.forward is an in-process channel, which is dialled by none", field, field)
		}
		if channel == f.Listen.Virtual() {
			return fmt.Errorf("%s.forward %q loops back to its own listener", field, f.Forward)
		}
	}
	return nil
}
