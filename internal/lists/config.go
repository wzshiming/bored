package lists

import (
	"path/filepath"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/ways/route"
)

// CacheDir is where the lists are downloaded, under the config directory.
func CacheDir(configDir string) string {
	return filepath.Join(configDir, "cache", "lists")
}

// ListOf is the list c configures, the files of its sources resolved against configDir.
func ListOf(c config.List, configDir string) (List, error) {
	list := List{Entries: c.Entries}
	for i, s := range c.Sources {
		source, err := sourceOf(s, configDir)
		if err != nil {
			return list, config.Errorf("sources[%d] %w", i, err)
		}
		list.Sources = append(list.Sources, source)
	}
	return list, list.Check()
}

// sourceOf is the source s configures: its file, resolved against configDir, or the one its URL is downloaded into.
func sourceOf(s config.Source, configDir string) (Source, error) {
	source := Source{Format: s.Format}
	file, err := value.Location{File: s.File, URL: s.URL, Download: s.Download}.Local(configDir, CacheDir(configDir))
	if err != nil {
		return source, err
	}
	source.File, source.Downloaded = file.Path, file.Downloaded
	if len(s.Options) != 0 {
		source.Options = make(Options, len(s.Options))
		for name, values := range s.Options {
			source.Options[name] = values
		}
	}
	return source, nil
}

// Resolve are the lists section configures, by name, the files of their sources resolved against configDir; one that
// Check would refuse is left out.
func Resolve(section []config.List, configDir string) map[string]List {
	resolved := make(map[string]List, len(section))
	for _, list := range section {
		if route.CheckListName(list.Name) != nil {
			continue
		}
		if l, err := ListOf(list, configDir); err == nil {
			resolved[list.Name] = l
		}
	}
	return resolved
}

// Check checks the section lists of the configuration: the names of the lists and their sources.
func Check(section []config.List) error {
	err := value.CheckNames("lists", section, func(section, name string) error {
		if err := route.CheckListName(name); err != nil {
			return config.Errorf("%s: %w", config.Term(section), err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, list := range section {
		if _, err := ListOf(list, ""); err != nil {
			return config.Errorf("%s: %w", config.Term(value.Item("lists", list.Name)), err)
		}
	}
	return nil
}
