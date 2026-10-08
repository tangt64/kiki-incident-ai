//go:build !linux && !windows

package main

import "errors"

func diskSpace(string) (diskUsage, error) {
	return diskUsage{}, errors.New("disk measurement is supported on Linux and Windows")
}
