package core

import (
	"errors"
	"slices"
	"strconv"
	"strings"
)

func validateMountOptions(p *NFSProfile) error {
	if !slices.Contains([]string{"3", "4.0", "4.1", "4.2"}, p.Version) || p.FstabPolicy != "required" || len(p.MountRecovery.Options) < 4 || len(p.MountRecovery.Options) > 24 {
		return errors.New("mount recovery requires required fstab, a pinned version and explicit safe mount options")
	}
	seen := map[string]string{}
	for _, option := range p.MountRecovery.Options {
		key, value, has := strings.Cut(option, "=")
		if key == "nfsvers" {
			key = "vers"
		}
		if _, exists := seen[key]; exists {
			return errors.New("duplicate mount option")
		}
		if !has {
			if !slices.Contains([]string{"rw", "ro", "hard", "nosuid", "nodev", "noexec", "sync", "nolock", "_netdev"}, key) {
				return errors.New("unsafe or unsupported mount option")
			}
			value = key
		} else if key == "vers" {
			if value != p.Version {
				return errors.New("mount version differs from profile")
			}
		} else if key == "proto" {
			if value != "tcp" {
				return errors.New("mount recovery requires TCP")
			}
		} else {
			if !slices.Contains([]string{"port", "mountport", "timeo", "retrans", "actimeo", "rsize", "wsize"}, key) {
				return errors.New("unsafe or unsupported mount option")
			}
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 || n > 1048576 || (key == "port" || key == "mountport") && (n < 1 || n > 65535) || (key == "timeo" || key == "retrans" || key == "rsize" || key == "wsize") && n == 0 {
				return errors.New("invalid numeric mount option")
			}
		}
		seen[key] = value
	}
	if seen["vers"] != p.Version || seen["proto"] != "tcp" || seen["hard"] == "" || (seen["rw"] == "") == (seen["ro"] == "") || seen["port"] != "" && seen["port"] != strconv.Itoa(p.Port) || seen["port"] == "" && p.Port != 2049 {
		return errors.New("mount recovery requires one rw/ro mode, hard, pinned version, TCP and matching port")
	}
	if p.Version == "3" && seen["nolock"] == "" {
		return errors.New("limited NFS v3 recovery requires an explicit existing nolock policy; lock daemons are not started")
	}
	for _, option := range p.RequiredOptions {
		key, value, has := strings.Cut(option, "=")
		if key == "nfsvers" {
			key = "vers"
		}
		if !has {
			value = key
		}
		if seen[key] != value {
			return errors.New("required diagnostic option missing from mount plan")
		}
	}
	for _, option := range p.ForbiddenOptions {
		if slices.Contains(p.MountRecovery.Options, option) {
			return errors.New("forbidden option in mount plan")
		}
	}
	return nil
}

func validateNFSMountRecovery(p ServiceProfile) error {
	n := p.NFS
	if n == nil || n.MountRecovery == nil || p.Manager != "direct" || p.ExpectedState != "mounted" || p.Resource.Name == "/" || n.Permissions == nil || n.Permissions.User == "" || !n.Permissions.Read || !n.Permissions.Execute || slices.Contains(n.MountRecovery.Options, "rw") && !n.Permissions.Write {
		return errors.New("NFS recovery requires an explicit mount plan and effective-caller read/execute (and rw write) verification")
	}
	for _, path := range []string{"/proc", "/sys", "/dev", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64"} {
		if p.Resource.Name == path || strings.HasPrefix(p.Resource.Name, path+"/") {
			return errors.New("system paths cannot be recovery mount targets")
		}
	}
	return validateMountOptions(n)
}
