package config

import (
	"fmt"
)

// Term is what an Error calls by the words of the configuration: the path of a field, as proxies[office].listen, a
// section, or another word of it that a program may call otherwise.
type Term string

// Error is why a configuration is refused, its words apart from what it names, for a program that names them
// otherwise: its text is that of fmt.Errorf(Format, Args...), whose Terms and Errors the program may say in its own.
type Error struct {
	Format string
	Args   []any
}

// Errorf is the Error of format and args, as fmt.Errorf takes them.
func Errorf(format string, args ...any) error { return &Error{Format: format, Args: args} }

// Error is the text of e.
func (e *Error) Error() string { return fmt.Errorf(e.Format, e.Args...).Error() }

// Unwrap are the errors among what e names, as errors.Is and errors.As look into them.
func (e *Error) Unwrap() []error {
	var errs []error
	for _, arg := range e.Args {
		if err, ok := arg.(error); ok {
			errs = append(errs, err)
		}
	}
	return errs
}
