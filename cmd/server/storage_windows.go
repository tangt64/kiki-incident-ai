package main

import (
	"syscall"
	"unsafe"
)

func diskSpace(path string) (diskUsage, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return diskUsage{}, err
	}
	var available, total, free uint64
	r, _, e := syscall.NewLazyDLL("kernel32.dll").NewProc("GetDiskFreeSpaceExW").Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&available)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&free)))
	if r == 0 {
		return diskUsage{}, e
	}
	return diskUsage{Total: total, Free: available}, nil
}
