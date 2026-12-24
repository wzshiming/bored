package handover

import (
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

const listenAt = "JUMPWAY_HANDOVER_LISTEN"

func TestMain(m *testing.M) {
	if address := os.Getenv(listenAt); address != "" {
		if _, err := net.Listen("tcp", address); err != nil {
			println(err.Error())
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestAnotherUserListensOnceRootIsDone(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener = Listener(listener)
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	asNobody := func() ([]byte, error) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(exe)
		cmd.Env = append(os.Environ(), listenAt+"="+listener.Addr().String())
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 501, Gid: 20}}
		return cmd.CombinedOutput()
	}
	if _, err := asNobody(); err == nil {
		t.Error("another user listens at an address that root listens at")
	}
	// The end that closes first is the one that lingers.
	_ = conn.Close()
	_ = listener.Close()
	if out, err := asNobody(); err != nil {
		t.Errorf("listen as another user: %v: %s", err, out)
	}
}
