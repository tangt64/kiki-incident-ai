//go:build !windows

package main

import "os"

func protectSSHCredentialFile(f *os.File) error {
	return f.Chmod(0600)
}
