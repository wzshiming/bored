package bored

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/wzshiming/bored/config"
)

// module is the import path of this directory.
const module = "github.com/wzshiming/bored"

// sectionDirs are the directories of the sections of the configuration, by the keys of its file: a key without its "_".
func sectionDirs() []string {
	var names []string
	for field := range reflect.TypeFor[config.Config]().Fields() {
		if key, _, _ := strings.Cut(field.Tag.Get("yaml"), ","); key != "" {
			names = append(names, strings.ReplaceAll(key, "_", ""))
		}
	}
	return names
}

// The directories of internal besides those of the sections: what puts the sections together, the checks of the whole and
// what runs it, and what they share.
const (
	sectionsDir = "sections"
	engineDir   = "engine"
	libDir      = "lib"
)

// ipDir is the one section that the others read, as their addresses are of the families it leaves on.
const ipDir = "ip"

// imports calls visit with the imports of every file below this directory, those of the tests and of the other systems
// included, and returns how many files there are.
func imports(t *testing.T, visit func(path string, imported []string)) int {
	t.Helper()
	files := 0
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || filepath.Ext(path) != ".go" {
			return err
		}
		files++
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		imported := make([]string, len(file.Imports))
		for i, spec := range file.Imports {
			if imported[i], err = strconv.Unquote(spec.Path.Value); err != nil {
				return err
			}
		}
		visit(path, imported)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// TestDirectoriesAreTheSections checks that internal has a directory for each section of the configuration, and no other
// one but those that put the sections together or hold what they share.
func TestDirectoriesAreTheSections(t *testing.T) {
	entries, err := os.ReadDir("internal")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, entry := range entries {
		got = append(got, entry.Name())
	}
	want := append(sectionDirs(), sectionsDir, engineDir, libDir)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("internal holds %q, want a directory for each section and those that are of none: %q", got, want)
	}
}

// TestSectionsKnowNoOther checks that nothing imports the package of a section but what puts them together and what is
// below that section. What is in a directory below one, as dns/fakeip, is for all.
func TestSectionsKnowNoOther(t *testing.T) {
	dirs := sectionDirs()
	imports(t, func(path string, imported []string) {
		dir := filepath.ToSlash(filepath.Dir(path))
		below, ok := strings.CutPrefix(dir, "internal/")
		if !ok {
			// Only this package, client and config are for other programs, and config needs nothing of the others.
			if dir == "config" && !strings.HasSuffix(path, "_test.go") {
				for _, name := range imported {
					if strings.HasPrefix(name, module) {
						t.Errorf("%s imports %s", path, name)
					}
				}
			}
			if !slices.Contains([]string{".", "client", "cmd/bored", "config", "e2e"}, dir) {
				t.Errorf("%s is a package for other programs: move it below internal", dir)
			}
			return
		}
		of, _, _ := strings.Cut(below, "/")
		if of == sectionsDir || of == engineDir {
			return
		}
		for _, name := range imported {
			to, ok := strings.CutPrefix(name, module+"/internal/")
			if !ok || to == ipDir {
				continue
			}
			top, _, _ := strings.Cut(to, "/")
			if top == sectionsDir || top == engineDir || to != of && slices.Contains(dirs, to) {
				t.Errorf("%s imports %s, a section or what puts them together", path, name)
			}
		}
	})
}

// TestImportsNothingOfTheProgramAround checks every file below this directory for imports of JumpWay, the program it was
// split from, and of what is for a program around it to use: asking for administrator privileges, and looking at the
// other processes.
func TestImportsNothingOfTheProgramAround(t *testing.T) {
	within := func(path, root string) bool { return path == root || strings.HasPrefix(path, root+"/") }
	ofTheProgram := []string{
		"github.com/wzshiming/jumpway",
		"github.com/wzshiming/elevate",
		"github.com/shirou/gopsutil/v4",
	}
	files := imports(t, func(path string, imported []string) {
		for _, name := range imported {
			if slices.ContainsFunc(ofTheProgram, func(root string) bool { return within(name, root) }) {
				t.Errorf("%s imports %s, which is for the program around the runtime", path, name)
			}
		}
	})
	if files < 100 {
		t.Fatalf("checked %d files, want all of the runtime", files)
	}
}
