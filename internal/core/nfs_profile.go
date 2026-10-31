package core

import (
	"errors"
	"net"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

type NFSAccessPolicy struct {
	User    string `json:"user,omitempty"`
	UID     *int   `json:"uid,omitempty"`
	GID     *int   `json:"gid,omitempty"`
	Mode    string `json:"mode,omitempty"`
	Read    bool   `json:"read"`
	Write   bool   `json:"write"`
	Execute bool   `json:"execute"`
}
type NFSExportClient struct {
	Client           string   `json:"client"`
	RequiredOptions  []string `json:"required_options,omitempty"`
	ForbiddenOptions []string `json:"forbidden_options,omitempty"`
}
type NFSMountRecoveryPolicy struct {
	UseSudo        bool     `json:"use_sudo"`
	Options        []string `json:"options"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

type NFSProfile struct {
	MountRecovery         *NFSMountRecoveryPolicy `json:"mount_recovery,omitempty"`
	Server                string                  `json:"server,omitempty"`
	ServerAliases         []string                `json:"server_aliases,omitempty"`
	ExportPath            string                  `json:"export_path,omitempty"`
	Version               string                  `json:"version,omitempty"`
	Port                  int                     `json:"port"`
	Transport             string                  `json:"transport"`
	NetworkTimeoutSeconds int                     `json:"network_timeout_seconds"`
	FstabPolicy           string                  `json:"fstab_policy,omitempty"` // required, optional, absent
	RequiredOptions       []string                `json:"required_options,omitempty"`
	ForbiddenOptions      []string                `json:"forbidden_options,omitempty"`
	Clients               []NFSExportClient       `json:"clients,omitempty"`
	Permissions           *NFSAccessPolicy        `json:"permissions,omitempty"` // explicit bounded metadata/access probe
	ReadAsRoot            bool                    `json:"read_as_root"`
}

func validNFSPath(v string) bool {
	if !strings.HasPrefix(v, "/") || path.Clean(v) != v || len(v) > 512 || strings.Contains(v, "\\") {
		return false
	}
	return !strings.ContainsFunc(v, func(r rune) bool { return unicode.IsControl(r) })
}
func validNFSHost(v string) bool {
	if ip := net.ParseIP(v); ip != nil {
		return true
	}
	if len(v) < 1 || len(v) > 253 {
		return false
	}
	for _, part := range strings.Split(strings.TrimSuffix(v, "."), ".") {
		if len(part) < 1 || len(part) > 63 || strings.Trim(part, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
	}
	return true
}

var nfsOption = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.-]*(=[a-zA-Z0-9_./:@%+:-]+)?$`)
var nfsClient = regexp.MustCompile(`^[a-zA-Z0-9_*?@:\[][a-zA-Z0-9_.:*?/@\[\]-]{0,252}$`)

func validateNFSOptions(required, forbidden []string) error {
	if len(required) > 32 || len(forbidden) > 32 {
		return errors.New("NFS option policy limit exceeded")
	}
	seen := map[string]bool{}
	groups := map[string]string{"rw": "access", "ro": "access", "hard": "retry", "soft": "retry", "softerr": "retry", "sync": "sync", "async": "sync", "root_squash": "root", "no_root_squash": "root", "all_squash": "all", "no_all_squash": "all", "secure": "secure", "insecure": "secure", "subtree_check": "subtree", "no_subtree_check": "subtree"}
	values := map[string]string{}
	for _, option := range required {
		key, _, _ := strings.Cut(option, "=")
		if group := groups[option]; group != "" {
			key = group
		}
		if old, ok := values[key]; ok && old != option {
			return errors.New("contradictory required NFS options")
		}
		values[key] = option
	}
	for _, option := range append(append([]string(nil), required...), forbidden...) {
		key, _, _ := strings.Cut(option, "=")
		if !nfsOption.MatchString(option) || slices.Contains([]string{"password", "pass", "credentials", "secret", "token"}, strings.ToLower(key)) || seen[option] {
			return errors.New("invalid, duplicate or conflicting NFS option policy")
		}
		seen[option] = true
	}
	return nil
}
func (p *NFSProfile) normalize(kind string) error {
	if p.NetworkTimeoutSeconds == 0 {
		p.NetworkTimeoutSeconds = 3
	}
	if p.NetworkTimeoutSeconds < 1 || p.NetworkTimeoutSeconds > 5 {
		return errors.New("NFS network timeout must be 1..5 seconds")
	}
	if p.Transport == "" {
		p.Transport = "tcp"
	}
	if p.Transport != "tcp" {
		return errors.New("NFS diagnostics currently support TCP transport only")
	}
	if p.Port == 0 {
		p.Port = 2049
	}
	if p.Port < 1 || p.Port > 65535 {
		return errors.New("invalid NFS TCP port")
	}
	if !slices.Contains([]string{"", "3", "4", "4.0", "4.1", "4.2"}, p.Version) {
		return errors.New("unsupported NFS protocol version")
	}
	if p.FstabPolicy == "" {
		p.FstabPolicy = "required"
	}
	if !slices.Contains([]string{"required", "optional", "absent"}, p.FstabPolicy) {
		return errors.New("invalid fstab policy")
	}
	if kind == "nfs-mount" && (!validNFSHost(p.Server) || !validNFSPath(p.ExportPath)) {
		return errors.New("NFS mount requires a server and an absolute export path")
	}
	if kind == "nfs-export" && (p.ExportPath != "" || len(p.ServerAliases) > 0) {
		return errors.New("export resource path is the export identity")
	}
	if p.Server != "" && !validNFSHost(p.Server) {
		return errors.New("invalid NFS server address")
	}
	if len(p.ServerAliases) > 8 {
		return errors.New("NFS server alias limit exceeded")
	}
	for _, host := range p.ServerAliases {
		if !validNFSHost(host) {
			return errors.New("invalid NFS server alias")
		}
	}
	if err := validateNFSOptions(p.RequiredOptions, p.ForbiddenOptions); err != nil {
		return err
	}
	if len(p.Clients) > 16 || kind == "nfs-mount" && len(p.Clients) > 0 {
		return errors.New("invalid NFS client policy")
	}
	seen := map[string]bool{}
	for _, c := range p.Clients {
		if !nfsClient.MatchString(c.Client) || seen[c.Client] {
			return errors.New("invalid or duplicate NFS export client")
		}
		seen[c.Client] = true
		if err := validateNFSOptions(append(append([]string(nil), p.RequiredOptions...), c.RequiredOptions...), append(append([]string(nil), p.ForbiddenOptions...), c.ForbiddenOptions...)); err != nil {
			return err
		}
	}
	if kind == "nfs-export" && len(p.Clients) == 0 {
		return errors.New("NFS export requires explicit client selectors")
	}
	if p.Permissions != nil {
		a := p.Permissions
		if a.User != "" && !executionUser.MatchString(a.User) || a.UID != nil && (*a.UID < 0 || int64(*a.UID) > 4294967294) || a.GID != nil && (*a.GID < 0 || int64(*a.GID) > 4294967294) || a.Mode != "" && !regexp.MustCompile(`^[0-7]{4}$`).MatchString(a.Mode) {
			return errors.New("invalid NFS permission policy")
		}
		if a.User == "" && a.UID == nil && a.GID == nil && a.Mode == "" && !a.Read && !a.Write && !a.Execute {
			return errors.New("empty NFS permission policy")
		}
	}
	if p.MountRecovery != nil {
		if kind != "nfs-mount" {
			return errors.New("only mount resources support mount recovery")
		}
		if p.MountRecovery.TimeoutSeconds == 0 {
			p.MountRecovery.TimeoutSeconds = 10
		}
		if p.MountRecovery.TimeoutSeconds < 1 || p.MountRecovery.TimeoutSeconds > 15 {
			return errors.New("invalid mount command timeout")
		}
		if err := validateMountOptions(p); err != nil {
			return err
		}
	}
	return nil
}
func cloneNFSProfile(in *NFSProfile) *NFSProfile {
	if in == nil {
		return nil
	}
	p := *in
	if in.MountRecovery != nil {
		m := *in.MountRecovery
		m.Options = append([]string(nil), m.Options...)
		p.MountRecovery = &m
	}
	p.ServerAliases = append([]string(nil), p.ServerAliases...)
	p.RequiredOptions = append([]string(nil), p.RequiredOptions...)
	p.ForbiddenOptions = append([]string(nil), p.ForbiddenOptions...)
	p.Clients = append([]NFSExportClient(nil), p.Clients...)
	for i := range p.Clients {
		p.Clients[i].RequiredOptions = append([]string(nil), p.Clients[i].RequiredOptions...)
		p.Clients[i].ForbiddenOptions = append([]string(nil), p.Clients[i].ForbiddenOptions...)
	}
	if in.Permissions != nil {
		a := *in.Permissions
		if a.UID != nil {
			n := *a.UID
			a.UID = &n
		}
		if a.GID != nil {
			n := *a.GID
			a.GID = &n
		}
		p.Permissions = &a
	}
	return &p
}
