package bored

import (
	"errors"
	"log/slog"
	"path/filepath"
	"sync"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/engine"
	"github.com/wzshiming/bored/internal/engine/endpoint"
	"github.com/wzshiming/bored/internal/lib/log"
	"github.com/wzshiming/bored/internal/sections"
	"github.com/wzshiming/bored/internal/sshconfig"
)

// Validate checks conf, which a program composed or config.Load read, as Start and Reload do before they run it, and
// returns the first problem found, by the name of its field. It leaves conf as it is, and tells nothing of what is only
// known once it runs, such as a port that is taken.
func Validate(conf *config.Config) error { return sections.Validate(conf) }

// SSHServers reads the servers of the section ssh_config, in the order of its file: none when it is not enabled. A program
// lists them by it, or has a runtime of other privileges, which should not read the file, take them in the section servers.
func SSHServers(conf config.SSHConfig) ([]config.Server, error) { return sshconfig.Load(conf) }

// Options is what Start runs.
type Options struct {
	// Dir is the directory of the files of the runtime: what it keeps, and what the paths of the configuration with a
	// leading dot, as ./ads.txt, are below; those without are the paths of the process. The working directory unless given.
	Dir string
	// Config is the configuration file; config.yaml of Dir unless given.
	Config string
	// Log receives what the runtime logs; text on stderr unless given. It is that of the process: the runtime started last
	// sets it.
	Log slog.Handler
}

// Runtime is one that runs, until Stop.
type Runtime struct {
	engine *engine.Engine
	config string
	stop   func()
	// startErr is why some of the configuration did not start with Start.
	startErr error
}

// The errors Start, Reload and Runtime.StartError return are these, as errors.Is tells.
var (
	// ErrRefused is that of a configuration file that cannot be read or is not valid, of which nothing runs.
	ErrRefused = engine.ErrRefused
	// ErrAPI and ErrMetrics are those of a REST API and of metrics that are not served where the configuration tells to.
	ErrAPI     = endpoint.ErrAPI
	ErrMetrics = endpoint.ErrMetrics
)

// Start runs the configuration. It fails, and runs nothing, when that is refused, as it cannot be read or is not valid.
// What fails to start later, such as a proxy whose port is taken, is logged, and tried again; StartError tells it.
func Start(options Options) (*Runtime, error) {
	if options.Dir == "" {
		options.Dir = "."
	}
	if options.Config == "" {
		options.Config = filepath.Join(options.Dir, "config.yaml")
	}
	log.SetHandler(options.Log)
	e := engine.New(options.Dir)
	r := &Runtime{engine: e, config: options.Config, stop: sync.OnceFunc(func() {
		e.Stop()
		e.Wait()
	})}
	e.Start()
	if err := e.ApplyFile(r.config); errors.Is(err, engine.ErrRefused) {
		r.Stop()
		return nil, err
	} else if err != nil {
		log.Error(err, "Apply the configuration")
		r.startErr = err
	}
	return r, nil
}

// StartError is why some of the configuration did not start with Start, nil when all of it did. It stays as it was then,
// though what failed is tried again.
func (r *Runtime) StartError() error { return r.startErr }

// Reload reads the configuration file again and has what changed in it replaced, while the rest goes on. A file that is
// refused changes nothing. It returns why it is, or what failed to start, which is tried again.
func (r *Runtime) Reload() error { return r.engine.ApplyFile(r.config) }

// Stop stops all that runs, and returns once it ended.
func (r *Runtime) Stop() { r.stop() }
