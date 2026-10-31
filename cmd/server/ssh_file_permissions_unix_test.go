//go:build !windows

package main

import (
	"os"
	"testing"
)

func assertPrivateSSHFile(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("credential file mode: %o", info.Mode().Perm())
	}
}
