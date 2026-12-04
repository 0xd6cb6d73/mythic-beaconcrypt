package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// scripts/go.sh links .build/native-target/release/libbeaconcrypt.a into every
// binary it builds, so it must refuse an archive whose bytes are not the
// pinned release's for this host, even when its version marker matches.
func TestGoScriptRunsOnlyWithThePinnedNativeArchive(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"go.mod", "go.sum", "scripts/go.sh", "scripts/build-native.sh", "scripts/beaconcrypt-releases.txt"} {
		copyFile(t, name, filepath.Join(root, name))
	}
	cache := filepath.Join(".build", "native-target")
	copyFile(t, filepath.Join(cache, "module-version"), filepath.Join(root, cache, "module-version"))
	pinned, err := os.ReadFile(filepath.Join(cache, "release", "libbeaconcrypt.a"))
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, cache, "release", "libbeaconcrypt.a")
	if err := os.MkdirAll(filepath.Dir(archive), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(contents []byte) (string, string, error) {
		if err := os.WriteFile(archive, contents, 0o644); err != nil {
			t.Fatal(err)
		}
		command := exec.Command(filepath.Join(root, "scripts", "go.sh"), "env", "GOHOSTOS")
		command.Env = append(os.Environ(), "GOWORK=off")
		var stdout, stderr bytes.Buffer
		command.Stdout, command.Stderr = &stdout, &stderr
		err := command.Run()
		return strings.TrimSpace(stdout.String()), stderr.String(), err
	}

	if stdout, stderr, err := run(pinned); err != nil || stdout != runtime.GOOS {
		t.Fatalf("go.sh refused the pinned archive: %v, stdout %q, stderr %q", err, stdout, stderr)
	}
	modified := bytes.Clone(pinned)
	modified[len(modified)/2] ^= 1
	stdout, stderr, err := run(modified)
	if err == nil || stdout != "" {
		t.Fatalf("go.sh ran go with a modified archive: stdout %q, stderr %q", stdout, stderr)
	}
	if !strings.Contains(stderr, "not the pinned Beaconcrypt") {
		t.Fatalf("go.sh refused the modified archive without saying why: %q", stderr)
	}
}

func copyFile(t *testing.T, source, destination string) {
	t.Helper()
	info, err := os.Stat(source)
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, contents, info.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
}
