package config_test

import (
	"errors"
	"io/fs"
	"testing"

	"github.com/wzshiming/bored"
	"github.com/wzshiming/bored/config"
)

// TestError has an Error read as fmt.Errorf of what it was made of, and be looked into.
func TestError(t *testing.T) {
	err := config.Errorf("%s: %w", config.Term("lists[a]"), config.Errorf("sources[%d] %w", 0, fs.ErrNotExist))
	if want := "lists[a]: sources[0] file does not exist"; err.Error() != want || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("err = %v, want %s", err, want)
	}
}

// TestValidateNamesTerms has what is refused keep what it names.
func TestValidateNamesTerms(t *testing.T) {
	err := bored.Validate(&config.Config{TUN: config.TUN{ForwardWay: "b"}})
	var told *config.Error
	if !errors.As(err, &told) || len(told.Args) != 3 || told.Args[0] != config.Term("tun.forward_way") || told.Args[2] != config.Term("ways") {
		t.Errorf("refused as %v: %+v", err, told)
	}
}
