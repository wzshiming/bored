package lists

import (
	"errors"

	"github.com/wzshiming/bored/internal/lib/log"
)

// LogList logs what became of a load of a source of a list, for New.
func LogList(name string, source int, status SourceStatus) {
	if status.Error != "" {
		log.Error(errors.New(status.Error), "List", "list", name, "source", source+1)
		return
	}
	log.Info("List", "list", name, "source", source+1, "format", status.Format, "entries", status.Entries,
		"ignored", status.Ignored, "skipped", status.Skipped)
}

// LogHostsFile logs what became of a load of a hosts file of a resolver, for NewHosts.
func LogHostsFile(name string, file int, status SourceStatus) {
	if status.Error != "" {
		log.Error(errors.New(status.Error), "Open File", "resolver", name, "hosts_file", file+1)
		return
	}
	log.Info("Open File", "resolver", name, "hosts_file", file+1, "entries", status.Entries, "skipped", status.Skipped)
}
