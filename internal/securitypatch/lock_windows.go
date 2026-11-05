//go:build windows

package securitypatch

import (
	"os"
)

func syncParent(string) error { return nil }

func lockState(path string) (func(), error) {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	return func() { _ = f.Close(); _ = os.Remove(path) }, nil
}
