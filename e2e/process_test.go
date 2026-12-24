//go:build e2e && (darwin || linux || windows)

package e2e

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// ttBored is the program the tests run, a build of ./cmd/bored: the one BORED names, or else one TestMain builds.
var ttBored string

// TestMain finds the program, or builds it from this module, before any test runs.
func TestMain(m *testing.M) {
	os.Exit(func() int {
		path, remove, err := ttFindBored()
		if err != nil {
			fmt.Fprintln(os.Stderr, "e2e:", err)
			return 1
		}
		defer remove()
		ttBored = path
		return m.Run()
	}())
}

// ttFindBored returns the path of the program, and what removes it once it was built for this run.
func ttFindBored() (path string, remove func(), err error) {
	if path := os.Getenv("BORED"); path != "" {
		// The program runs in another directory.
		path, err := filepath.Abs(path)
		if err != nil {
			return "", nil, fmt.Errorf("BORED: %w", err)
		}
		if info, err := os.Stat(path); err != nil {
			return "", nil, fmt.Errorf("BORED: %w", err)
		} else if info.IsDir() {
			return "", nil, fmt.Errorf("BORED: %s is a directory, not a build of ./cmd/bored", path)
		}
		return path, func() {}, nil
	}
	dir, err := os.MkdirTemp("", "bored-e2e-")
	if err != nil {
		return "", nil, err
	}
	path = filepath.Join(dir, "bored")
	if runtime.GOOS == "windows" {
		path += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", path, "github.com/wzshiming/bored/cmd/bored").CombinedOutput(); err != nil {
		os.RemoveAll(dir)
		return "", nil, fmt.Errorf("build ./cmd/bored: %w; set BORED to a build of it, or run where go builds this module\n%s", err, out)
	}
	return path, func() { os.RemoveAll(dir) }, nil
}

// ttProcess is a program that runs beside the test.
type ttProcess struct {
	cmd *exec.Cmd
	out ttOutput
	// exited is closed once the program exited, with its error in err.
	exited chan struct{}
	err    error
	// interrupt asks the program to end, once.
	interrupt func() error
}

// ttStartProcess runs the program at path with args in dir, with the environment of the test but for the variables of
// the proxies, such as no_proxy, which would send some of its traffic past what the test expects it to go through.
func ttStartProcess(path, dir string, args ...string) (*ttProcess, error) {
	p := &ttProcess{cmd: exec.Command(path, args...), exited: make(chan struct{})}
	p.cmd.Dir = dir
	for _, variable := range os.Environ() {
		if name, _, _ := strings.Cut(variable, "="); !strings.HasSuffix(strings.ToLower(name), "_proxy") {
			p.cmd.Env = append(p.cmd.Env, variable)
		}
	}
	p.cmd.Stdout, p.cmd.Stderr = &p.out, &p.out
	ttInterruptible(p.cmd)
	if err := p.cmd.Start(); err != nil {
		return nil, err
	}
	if err := ttTie(p.cmd.Process); err != nil {
		p.cmd.Process.Kill()
		p.cmd.Wait()
		return nil, fmt.Errorf("tie it to the test: %w", err)
	}
	p.interrupt = sync.OnceValue(func() error { return ttInterrupt(p.cmd.Process) })
	go func() {
		p.err = p.cmd.Wait()
		close(p.exited)
	}()
	return p, nil
}

// stop has the program end by itself, so that it takes back what it changed of the system, and kills it once it did not
// within grace, which is an error.
func (p *ttProcess) stop(grace time.Duration) error {
	err := p.interrupt()
	if err == nil {
		select {
		case <-p.exited:
			return nil
		case <-time.After(grace):
			err = fmt.Errorf("it did not exit within %v of the interrupt", grace)
		}
	} else {
		select {
		case <-p.exited:
			// It ended before.
			return nil
		default:
			err = fmt.Errorf("interrupt it: %w", err)
		}
	}
	p.kill()
	return err
}

func (p *ttProcess) kill() {
	p.cmd.Process.Kill()
	<-p.exited
}

// ttOutput keeps what a process writes to both of its streams.
type ttOutput struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (out *ttOutput) Write(p []byte) (int, error) {
	out.mu.Lock()
	defer out.mu.Unlock()
	return out.buf.Write(p)
}

func (out *ttOutput) String() string {
	out.mu.Lock()
	defer out.mu.Unlock()
	return strings.TrimSpace(out.buf.String())
}

// ttFreeAddresses returns n addresses of 127.0.0.1 with a free port each, for a program that has to be told where to
// listen.
func ttFreeAddresses(t *testing.T, n int) []string {
	t.Helper()
	var addresses []string
	for range n {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		// Held until all are found, so that no two are the same.
		defer ln.Close()
		addresses = append(addresses, ln.Addr().String())
	}
	return addresses
}
