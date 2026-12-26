package sshconfig

import (
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/wzshiming/bored/config"
)

// fakeHome points the SSH config at a home of the test's own.
func fakeHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	previous := sshHome
	sshHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { sshHome = previous })
	return home
}

func writeFile(t *testing.T, file, content string) {
	t.Helper()
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Each Host without a pattern is a server, configured as ssh would: the first value of each keyword of the blocks that
// match it, Host * and Include among them.
func TestSSHConfigLoad(t *testing.T) {
	home := fakeHome(t)
	ssh := filepath.Join(home, ".ssh")
	writeFile(t, filepath.Join(ssh, "id_ed25519"), "key")
	writeFile(t, filepath.Join(ssh, "work_key"), "key")
	writeFile(t, filepath.Join(ssh, "config"), `
# The work servers.
Include conf.d/*

Host jump bastion
    HostName bastion.example.com
    User alice
    Port 2222
    IdentityFile ~/.ssh/work_key
    IdentityFile ~/.ssh/missing_key

Host web-*  !web-old
    User deploy

Host web-1 jump
    HostName=10.0.0.5

Match host db
    User nobody

Host "quoted"
    User   "bob"

Host *
    User fallback
    Port 22
`)
	if err := os.MkdirAll(filepath.Join(ssh, "conf.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(ssh, "conf.d", "lab"), "Host lab\n  HostName lab.example\n")

	if servers, err := Load((config.SSHConfig{})); err != nil || servers != nil {
		t.Fatalf("disabled: Load() = %v, %v, want none", servers, err)
	}
	servers, err := Load(config.SSHConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	defaultKey := "identity_file=" + filepath.Join(ssh, "id_ed25519")
	want := []config.Server{
		{Name: "lab", URLs: config.Hop{"ssh://fallback@lab.example:22?" + defaultKey}},
		{Name: "jump", URLs: config.Hop{"ssh://alice@bastion.example.com:2222?identity_file=" + filepath.Join(ssh, "work_key")}},
		{Name: "bastion", URLs: config.Hop{"ssh://alice@bastion.example.com:2222?identity_file=" + filepath.Join(ssh, "work_key")}},
		{Name: "web-1", URLs: config.Hop{"ssh://deploy@10.0.0.5:22?" + defaultKey}},
		{Name: "quoted", URLs: config.Hop{"ssh://bob@quoted:22?" + defaultKey}},
	}
	if !reflect.DeepEqual(servers, want) {
		t.Fatalf("Load() =\n%v\nwant\n%v", servers, want)
	}

	// A file named that is not there is an error; the default one is no servers.
	if _, err := Load((config.SSHConfig{Enabled: true, File: "nope"})); err == nil {
		t.Error("Load() of a missing file named succeeded")
	}
	if err := os.Remove(filepath.Join(ssh, "config")); err != nil {
		t.Fatal(err)
	}
	if servers, err := Load((config.SSHConfig{Enabled: true})); err != nil || servers != nil {
		t.Errorf("Load() without ~/.ssh/config = %v, %v, want none", servers, err)
	}
}

// A key path reads in the URL as it is, and what would end or change it is escaped, so that the hop reads it back.
func TestSSHQueryValue(t *testing.T) {
	for _, file := range []string{"/Users/zsm/.ssh/id_rsa", `C:\Users\me\.ssh\id_ed25519`, "/home/a b/k&e#y+%=?.pem", "/home/张三/.ssh/id_rsa"} {
		parsed, err := url.Parse("ssh://h:22?identity_file=" + queryValue(file) + "&identity_file=" + queryValue(file))
		if err != nil {
			t.Fatalf("%q: %v", file, err)
		}
		if got := parsed.Query()["identity_file"]; !reflect.DeepEqual(got, []string{file, file}) {
			t.Errorf("%q reads back as %q", file, got)
		}
	}
	if got := queryValue("/Users/zsm/.ssh/id_rsa"); got != "/Users/zsm/.ssh/id_rsa" {
		t.Errorf("queryValue() = %q, want the path as it is", got)
	}
}
