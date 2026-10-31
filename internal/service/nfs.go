package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"kiki-incident-ai/internal/core"
)

type NFSEntry struct {
	Target      string   `json:"target"`
	MountID     string   `json:"mount_id"`
	FSType      string   `json:"fstype"`
	Server      string   `json:"server"`
	ExportPath  string   `json:"export_path"`
	Client      string   `json:"client"`
	Options     []string `json:"options"`
	Unsupported bool     `json:"unsupported"`
	Conflict    bool     `json:"conflict"`
}
type NFSTable struct {
	State   string          `json:"state"`
	Entries []NFSEntry      `json:"entries"`
	Issues  []NFSParseIssue `json:"issues"`
}
type NFSParseIssue struct {
	Code    string `json:"code"`
	Line    int    `json:"line"`
	Related bool   `json:"related"`
	File    string `json:"file"`
}

var nfsConfigFile = regexp.MustCompile(`^/etc/exports\.d/[A-Za-z0-9_.-]{1,100}\.exports$`)
var nfsMode = regexp.MustCompile(`^[0-7]{4}$`)

type NFSNetwork struct {
	Code   string `json:"code"`
	State  string `json:"state"`
	Reason string `json:"reason"`
}
type NFSPermissions struct {
	State     string `json:"state"`
	UID       int    `json:"uid"`
	GID       int    `json:"gid"`
	Mode      string `json:"mode"`
	Directory bool   `json:"directory"`
	Actor     string `json:"actor"`
	ActorUID  int    `json:"actor_uid"`
	Read      *bool  `json:"read"`
	Write     *bool  `json:"write"`
	Execute   *bool  `json:"execute"`
	ACL       string `json:"acl"`
}
type NFSMountSafety struct {
	State    string `json:"state"`
	Reason   string `json:"reason"`
	ScopeID  string `json:"scope_id"`
	TargetID string `json:"target_id"`
}

type NFSSnapshot struct {
	MountSafety   NFSMountSafety `json:"mount_safety"`
	Kind          string         `json:"kind"`
	Path          string         `json:"path"`
	Actor         string         `json:"actor"`
	ActorUID      int            `json:"actor_uid"`
	Mounts        NFSTable       `json:"mounts"`
	Config        NFSTable       `json:"config"`
	ActiveExports NFSTable       `json:"active_exports"`
	NFSD          string         `json:"nfsd"`
	Versions      []string       `json:"versions"`
	Permissions   NFSPermissions `json:"permissions"`
	Network       []NFSNetwork   `json:"network"`
	NodeChecks    []IndexedCheck `json:"node_checks"`
	Changed       bool           `json:"changed"`
	Error         string         `json:"error"`
}
type NFSReader func(context.Context, core.ServiceProfile) (NFSSnapshot, error)
type NFSObserver struct {
	Read  NFSReader
	Probe ProbeFunc
	Now   func() time.Time
}

var _ Observer = NFSObserver{}
var _ ConfigurationValidator = NFSObserver{}

func nfsHostEqual(a, b string) bool {
	if ai, bi := net.ParseIP(a), net.ParseIP(b); ai != nil && bi != nil {
		return ai.Equal(bi)
	}
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}
func nfsSourceMatches(e NFSEntry, p *core.NFSProfile) bool {
	if e.ExportPath != p.ExportPath {
		return false
	}
	for _, server := range append([]string{p.Server}, p.ServerAliases...) {
		if nfsHostEqual(e.Server, server) {
			return true
		}
	}
	return false
}
func nfsClientEqual(a, b string) bool {
	if _, an, ae := net.ParseCIDR(a); ae == nil {
		if _, bn, be := net.ParseCIDR(b); be == nil {
			return an.String() == bn.String()
		}
	}
	if strings.HasPrefix(a, "@") || strings.HasPrefix(b, "@") {
		return a == b
	}
	return nfsHostEqual(a, b)
}
func nfsOptions(e NFSEntry, export bool) map[string]string {
	out := map[string]string{"access": "rw", "retry": "hard"}
	if export {
		out = map[string]string{"access": "ro", "sync": "sync", "root": "root_squash", "all": "no_all_squash", "secure": "secure", "subtree": "no_subtree_check", "wdelay": "wdelay", "sec": "sys"}
	}
	groups := map[string]string{"rw": "access", "ro": "access", "hard": "retry", "soft": "retry", "softerr": "retry", "sync": "sync", "async": "sync", "root_squash": "root", "no_root_squash": "root", "all_squash": "all", "no_all_squash": "all", "secure": "secure", "insecure": "secure", "subtree_check": "subtree", "no_subtree_check": "subtree", "wdelay": "wdelay", "no_wdelay": "wdelay"}
	for _, option := range e.Options {
		key, value, hasValue := strings.Cut(option, "=")
		if key == "nfsvers" {
			key = "vers"
		}
		if !hasValue {
			value = key
			if group := groups[key]; group != "" {
				key = group
			}
		}
		if key != "defaults" {
			out[key] = value
		}
	}
	if minor, ok := out["minorversion"]; ok && out["vers"] == "4" {
		out["vers"] = "4." + minor
	}
	if out["vers"] == "" && e.FSType == "nfs4" {
		out["vers"] = "4"
	}
	return out
}
func nfsHasOption(options map[string]string, option string) bool {
	probe := nfsOptions(NFSEntry{Options: []string{option}}, false)
	key, value, has := strings.Cut(option, "=")
	if key == "nfsvers" {
		key = "vers"
	}
	if has {
		return options[key] == value
	}
	for _, group := range []string{"access", "retry", "sync", "root", "all", "secure", "subtree", "wdelay"} {
		if probe[group] == option {
			return options[group] == option
		}
	}
	return options[key] == option
}
func nfsVersionMatches(expected, observed string) bool {
	if expected == "" {
		return true
	}
	if expected == "4" {
		return observed == "4" || strings.HasPrefix(observed, "4.")
	}
	return expected == observed
}

type nfsEvaluation struct {
	v                                           core.ServiceObservation
	configFailure, configUnknown, configInvalid bool
}

func (e *nfsEvaluation) finding(code, area, state, detail string) {
	e.v.Findings = append(e.v.Findings, core.ServiceFinding{Code: code, Area: area, State: state, Detail: detail})
	if area == "configuration" {
		e.configFailure = e.configFailure || state == "failed"
		e.configUnknown = e.configUnknown || state == "unknown"
	}
}
func (e *nfsEvaluation) optionPolicy(entry NFSEntry, required, forbidden []string, area, prefix string, export bool) {
	values := nfsOptions(entry, export)
	if entry.Conflict {
		e.finding(prefix+".conflicting_options", area, "failed", "Contradictory or duplicate option values require review")
		if area == "configuration" {
			e.configInvalid = true
		}
	}
	for _, option := range required {
		state := "passed"
		if !nfsHasOption(values, option) {
			state = "failed"
			if entry.Unsupported {
				state = "unknown"
			}
		}
		e.finding(prefix+".required_option", area, state, "Required option policy: "+option)
	}
	for _, option := range forbidden {
		state := "passed"
		if nfsHasOption(values, option) {
			state = "failed"
		} else if entry.Unsupported {
			state = "unknown"
		}
		e.finding(prefix+".forbidden_option", area, state, "Forbidden option policy: "+option)
	}
	if entry.Unsupported {
		e.finding(prefix+".unclassified_options", area, "unknown", "Unclassified or security-flavor-scoped options were withheld; complete semantics are not verified")
	}
}
func (e *nfsEvaluation) config(p core.ServiceProfile, s NFSSnapshot) {
	table := s.Config
	for i, issue := range table.Issues {
		if i >= 16 {
			break
		}
		source := "NFS configuration"
		if issue.File == "/etc/fstab" || issue.File == "/etc/exports" || nfsConfigFile.MatchString(issue.File) {
			source = issue.File
		}
		if issue.Line < 1 || issue.Line > 1000000 {
			continue
		}
		state := "unknown"
		if issue.Related && table.State == "invalid" {
			state = "failed"
		}
		e.finding("configuration.parse_location", "configuration", state, fmt.Sprintf("%s line %d requires syntax review; file contents withheld", source, issue.Line))
	}
	if table.State == "invalid" {
		e.configInvalid = true
		e.finding("configuration.syntax", "configuration", "failed", "A target-related fstab/exports syntax or numeric field error was found")
		return
	}
	if table.State != "ok" && table.State != "missing" {
		e.finding("configuration.unavailable", "configuration", "unknown", "Configuration was unreadable, incomplete or contains unclassified syntax")
		return
	}
	if p.Resource.Kind == "nfs-mount" {
		count := len(table.Entries)
		policy := p.NFS.FstabPolicy
		if count == 0 {
			state := "passed"
			if policy == "required" {
				state = "failed"
			}
			e.finding("configuration.fstab_entry", "configuration", state, "No matching fstab entry; compared with the profile persistence policy")
			return
		}
		if count > 1 {
			e.configInvalid = true
			e.finding("configuration.fstab_duplicate", "configuration", "failed", "Multiple fstab entries refer to the same mount target")
			return
		}
		if policy == "absent" {
			e.finding("configuration.fstab_forbidden", "configuration", "failed", "An fstab entry exists although the profile requires its absence")
			return
		}
		entry := table.Entries[0]
		if (entry.FSType != "nfs" && entry.FSType != "nfs4") || !nfsSourceMatches(entry, p.NFS) {
			e.finding("configuration.fstab_source", "configuration", "failed", "Configured filesystem type, server or export path differs from the profile")
		} else {
			e.finding("configuration.fstab_source", "configuration", "passed", "Configured NFS source matches the explicit profile")
		}
		opts := nfsOptions(entry, false)
		if p.NFS.Version != "" {
			state := "passed"
			if !nfsVersionMatches(p.NFS.Version, opts["vers"]) {
				state = "failed"
			}
			e.finding("configuration.fstab_version", "configuration", state, "Persistent protocol selection compared with the profile; an absent version does not pin negotiation")
		}
		e.optionPolicy(entry, p.NFS.RequiredOptions, p.NFS.ForbiddenOptions, "configuration", "configuration.fstab", false)
		return
	}
	e.exportPolicy(table, p, "configuration", "configuration.exports")
}
func (e *nfsEvaluation) exportPolicy(table NFSTable, p core.ServiceProfile, area, prefix string) {
	if table.State != "ok" && table.State != "missing" {
		e.finding(prefix+".unavailable", area, "unknown", "Export table was unreadable or its complete syntax could not be classified")
		return
	}
	expected := []string{}
	for _, client := range p.NFS.Clients {
		expected = append(expected, client.Client)
		matches := []NFSEntry{}
		for _, entry := range table.Entries {
			if nfsClientEqual(entry.Client, client.Client) {
				matches = append(matches, entry)
			}
		}
		if len(matches) != 1 {
			state := "failed"
			detail := "Expected exact export client selector is absent"
			if len(matches) > 1 {
				detail = "Duplicate export client selector"
				if area == "configuration" {
					e.configInvalid = true
				}
			}
			e.finding(prefix+".client", area, state, detail)
			continue
		}
		e.finding(prefix+".client", area, "passed", "Expected exact export client selector is present")
		e.optionPolicy(matches[0], append(append([]string(nil), p.NFS.RequiredOptions...), client.RequiredOptions...), append(append([]string(nil), p.NFS.ForbiddenOptions...), client.ForbiddenOptions...), area, prefix, true)
	}
	for _, entry := range table.Entries {
		if !slices.ContainsFunc(expected, func(client string) bool { return nfsClientEqual(client, entry.Client) }) {
			e.finding(prefix+".unexpected_client", area, "failed", "An export client selector is outside the explicit profile; wildcard/netgroup expansion is not inferred")
		}
	}
}
func (e *nfsEvaluation) runtime(p core.ServiceProfile, s NFSSnapshot) {
	if p.Resource.Kind == "nfs-export" {
		e.v.RuntimeState = s.NFSD
		e.v.RuntimeVerified = s.ActiveExports.State == "ok"
		e.exportPolicy(s.ActiveExports, p, "runtime", "runtime.exports")
		state := "unknown"
		if s.NFSD == "active" {
			state = "passed"
		} else if s.NFSD == "inactive" {
			state = "failed"
		}
		e.finding("runtime.nfsd", "runtime", state, "Kernel NFS server thread state; no service unit is assumed")
		if p.NFS.Version != "" {
			state = "unknown"
			if len(s.Versions) > 0 {
				state = "failed"
				for _, version := range s.Versions {
					if nfsVersionMatches(p.NFS.Version, version) || p.NFS.Version == "4.0" && version == "4" {
						state = "passed"
					}
				}
			}
			e.finding("runtime.nfs_version", "runtime", state, "Requested protocol compared with enabled kernel NFS versions")
		}
		if s.Config.State == "ok" && s.ActiveExports.State == "ok" {
			for _, desired := range s.Config.Entries {
				for _, active := range s.ActiveExports.Entries {
					if !nfsClientEqual(desired.Client, active.Client) {
						continue
					}
					a, b := nfsOptions(desired, true), nfsOptions(active, true)
					mismatch := false
					for key, value := range a {
						if key == "defaults" {
							continue
						}
						if b[key] != value {
							mismatch = true
						}
					}
					state := "passed"
					if mismatch {
						state = "failed"
					}
					if desired.Unsupported || active.Unsupported {
						state = "unknown"
					}
					e.finding("configuration.export_runtime_drift", "configuration", state, "Persistent and reported active options compared for the same exact client selector")
				}
			}
		}
		raw, _ := json.Marshal(s.ActiveExports.Entries)
		sum := sha256.Sum256(raw)
		e.v.InstanceID = "nfs-export-" + hex.EncodeToString(sum[:])
		return
	}
	if s.Mounts.State != "ok" {
		e.finding("runtime.mount_table", "runtime", "unknown", "Mount namespace information is unavailable or incomplete")
		return
	}
	if len(s.Mounts.Entries) == 0 {
		e.v.RuntimeState = "unmounted"
		e.v.RuntimeVerified = true
		state := "failed"
		if p.ExpectedState == "unmounted" {
			state = "passed"
		}
		e.finding("runtime.mount_present", "runtime", state, "No mount exists at the exact target in the SSH process mount namespace")
		return
	}
	if len(s.Mounts.Entries) > 1 {
		e.finding("runtime.mount_ambiguous", "runtime", "unknown", "Multiple mounts shadow the same target; visible instance is not inferred")
		return
	}
	entry := s.Mounts.Entries[0]
	e.v.RuntimeVerified = true
	e.v.RuntimeState = "mounted"
	e.v.InstanceID = "nfs-mount-" + entry.MountID
	if entry.Target != p.Resource.Name || (entry.FSType != "nfs" && entry.FSType != "nfs4") || !nfsSourceMatches(entry, p.NFS) {
		e.v.RuntimeState = "wrong_source"
		e.finding("runtime.mount_source", "runtime", "failed", "The exact target is occupied by a different filesystem or NFS source")
		return
	}
	if p.ExpectedState == "unmounted" {
		e.finding("runtime.unexpected_mount", "runtime", "failed", "NFS is mounted although an unmounted state is expected")
		return
	}
	e.finding("runtime.mount_source", "runtime", "passed", "Exact NFS mount target, server and export match the profile")
	options := nfsOptions(entry, false)
	if p.NFS.Version != "" {
		state := "passed"
		if options["vers"] == "" {
			state = "unknown"
		} else if !nfsVersionMatches(p.NFS.Version, options["vers"]) {
			state = "failed"
		}
		e.finding("runtime.mount_version", "runtime", state, "Negotiated NFS version compared with the profile")
	}
	if proto := options["proto"]; proto != "" && proto != "tcp" && proto != "tcp6" {
		e.finding("runtime.transport", "runtime", "failed", "The mounted transport differs from this TCP diagnostic profile")
	}
	e.optionPolicy(entry, p.NFS.RequiredOptions, p.NFS.ForbiddenOptions, "runtime", "runtime.mount", false)
}
func (e *nfsEvaluation) permissions(p core.ServiceProfile, s NFSSnapshot) {
	if p.Resource.Kind == "nfs-mount" && p.ExpectedState == "unmounted" {
		return
	}
	policy, value := p.NFS.Permissions, s.Permissions
	if policy == nil {
		e.finding("permissions.not_requested", "permissions", "unknown", "Filesystem metadata/access query was not explicitly configured")
		return
	}
	if value.State != "ok" {
		state := "unknown"
		if slices.Contains([]string{"denied", "missing", "stale"}, value.State) {
			state = "failed"
		}
		e.finding("permissions.metadata", "permissions", state, "Metadata/access probe could not complete: "+safeNFSMetadataState(value.State))
		return
	}
	if !nfsMode.MatchString(value.Mode) || value.UID < 0 || value.GID < 0 {
		e.finding("permissions.metadata", "permissions", "unknown", "Metadata projection contains invalid numeric ownership or mode")
		return
	}
	if !value.Directory {
		e.finding("permissions.directory", "permissions", "failed", "NFS target is not a directory")
	}
	acl := value.ACL
	if !slices.Contains([]string{"present", "absent", "unsupported"}, acl) {
		acl = "unknown"
	}
	e.finding("permissions.metadata", "permissions", "passed", fmt.Sprintf("Observed uid=%d gid=%d mode=%s acl_presence=%s; caller=%s uid=%d", value.UID, value.GID, value.Mode, acl, s.Actor, s.ActorUID))
	if value.Actor != s.Actor || value.ActorUID != s.ActorUID {
		e.finding("permissions.actor", "permissions", "unknown", "Metadata worker identity did not match the collector")
		return
	}
	if policy.User != "" && policy.User != value.Actor {
		e.finding("permissions.actor", "permissions", "unknown", "Application user differs from the SSH/sudo user; no account switch or application access is assumed")
	}
	for _, check := range []struct {
		name   string
		want   *int
		actual int
	}{{"uid", policy.UID, value.UID}, {"gid", policy.GID, value.GID}} {
		if check.want != nil {
			state := "passed"
			if *check.want != check.actual {
				state = "failed"
			}
			e.finding("permissions."+check.name, "permissions", state, "Numeric ownership compared with the explicit profile")
		}
	}
	if policy.Mode != "" {
		state := "passed"
		if policy.Mode != value.Mode {
			state = "failed"
		}
		e.finding("permissions.mode", "permissions", state, "POSIX mode bits compared with the explicit profile")
	}
	for _, check := range []struct {
		name     string
		required bool
		result   *bool
	}{{"read", policy.Read, value.Read}, {"write", policy.Write, value.Write}, {"execute", policy.Execute, value.Execute}} {
		if check.required {
			state := "unknown"
			if check.result != nil && (policy.User == "" || policy.User == value.Actor) {
				state = "failed"
				if *check.result {
					state = "passed"
				}
			}
			e.finding("permissions."+check.name, "permissions", state, "Effective-caller access query; no data was read or written")
		}
	}
	e.v.Limits = append(e.v.Limits, "Mode/UID/GID and access queries do not prove cross-host ID mapping, ACL/SELinux policy correctness or successful data writes")
}
func safeNFSMetadataState(value string) string {
	if slices.Contains([]string{"denied", "missing", "stale", "busy", "timeout", "not_requested", "unknown"}, value) {
		return value
	}
	return "unknown"
}
func (o NFSObserver) Observe(ctx context.Context, input core.ServiceProfile) (Observation, error) {
	p, err := core.NormalizedServiceProfile(input)
	if err != nil {
		return Observation{}, err
	}
	if (p.Resource.Kind != "nfs-mount" && p.Resource.Kind != "nfs-export") || p.NFS == nil {
		return Observation{}, errors.New("NFS observation requires an explicit NFS profile")
	}
	now := time.Now().UTC()
	if o.Now != nil {
		now = o.Now().UTC()
	}
	e := nfsEvaluation{v: Observation{ProfileID: p.ID, ProfileVersion: p.Version, Resource: p.Resource, ResourceKey: p.Resource.Key(), At: now, State: "unknown", FunctionalState: "unknown", ConfigurationState: "unknown", ExpectedState: p.ExpectedState}}
	finish := func() (Observation, error) {
		e.v.CompletedAt = time.Now().UTC()
		if o.Now != nil {
			e.v.CompletedAt = o.Now().UTC()
		}
		e.v.Evidence = []core.Evidence{{Time: e.v.CompletedAt, Source: "service-observation", Message: fmt.Sprintf("NFS profile=%s path=%s state=%s configuration=%s function=%s", p.ID, p.Resource.Name, e.v.State, e.v.ConfigurationState, e.v.FunctionalState)}}
		return e.v, nil
	}
	if o.Read == nil {
		e.v.Error = "NFS collector unavailable"
		return finish()
	}
	s, err := o.Read(ctx, p)
	if err != nil || s.Error != "" || s.Path != p.Resource.Name || s.Kind != p.Resource.Kind || s.Actor == "" || s.ActorUID < 0 {
		e.v.Error = "NFS collection failed; verify SSH, diagnostic privileges and required tools"
		return finish()
	}
	e.v.Owner = s.Actor
	uid := s.ActorUID
	e.v.UID = &uid
	if p.Resource.Kind == "nfs-mount" && p.NFS.MountRecovery != nil && regexp.MustCompile(`^nfs-mount-scope-[0-9a-f]{64}$`).MatchString(s.MountSafety.ScopeID) {
		e.v.RecoveryScopeID = s.MountSafety.ScopeID
		if regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(s.MountSafety.TargetID) {
			e.v.NFSMountTargetID = s.MountSafety.TargetID
		}
	}
	e.runtime(p, s)
	e.config(p, s)
	e.permissions(p, s)
	if p.ExpectedState != "unmounted" {
		seen := map[string]bool{}
		for _, check := range s.Network {
			state := check.State
			if !slices.Contains([]string{"passed", "failed", "unknown"}, state) {
				state = "unknown"
			}
			code := check.Code
			if !slices.Contains([]string{"network.nfs_tcp", "network.nfs_rpc", "network.mountd_rpc", "network.rpc_scope"}, code) {
				continue
			}
			seen[code] = true
			detail := "Node-side NFS TCP/RPC reachability; no mount or data I/O was performed"
			if check.Reason == "dns" {
				detail = "Node-side server name resolution failed"
			}
			e.finding(code, "network", state, detail)
		}
		if !seen["network.nfs_tcp"] {
			e.finding("network.unavailable", "network", "unknown", "No node-side network evidence was collected")
		}
		version := p.NFS.Version
		if version == "" && len(s.Mounts.Entries) == 1 {
			version = nfsOptions(s.Mounts.Entries[0], false)["vers"]
		}
		if version == "3" && (!seen["network.nfs_rpc"] || !seen["network.mountd_rpc"]) {
			e.finding("network.v3_rpc_scope", "network", "unknown", "NFS v3 requires separate NFS and mountd RPC evidence")
		}
	}
	for index, check := range p.Checks {
		result := core.ServiceCheckResult{Kind: check.Kind, From: check.From, State: "unknown", At: now}
		if check.From == "controller" && o.Probe != nil {
			result = o.Probe(ctx, check)
		} else if check.From == "node" {
			for _, node := range s.NodeChecks {
				if node.Index == index {
					result = node.Result
					break
				}
			}
		}
		result.Kind, result.From = check.Kind, check.From
		if !slices.Contains([]string{"passed", "failed", "unknown"}, result.State) {
			result.State = "unknown"
		}
		if result.At.IsZero() {
			result.At = now
		}
		e.v.Checks = append(e.v.Checks, result)
		e.finding("network.profile_tcp", "network", result.State, "Explicit TCP endpoint checked from the profile viewpoint: "+check.From)
	}
	e.v.ConfigurationState = "valid"
	if e.configInvalid {
		e.v.ConfigurationState = "invalid"
	} else if e.configFailure {
		e.v.ConfigurationState = "drift"
	} else if e.configUnknown {
		e.v.ConfigurationState = "unknown"
	}
	e.v.State, e.v.FunctionalState = "normal", "passed"
	for _, finding := range e.v.Findings {
		if finding.State == "failed" {
			e.v.State, e.v.FunctionalState = "unhealthy", "failed"
			break
		}
		if finding.State == "unknown" {
			e.v.State, e.v.FunctionalState = "unknown", "unknown"
		}
	}
	if p.ExpectedState == "mounted" && e.v.RuntimeState == "unmounted" {
		e.v.State = "missing"
	}
	if p.NFS.MountRecovery != nil && p.ExpectedState == "mounted" && e.v.RuntimeState == "unmounted" {
		ready := s.MountSafety.State == "ready" && e.v.RecoveryScopeID != "" && e.v.NFSMountTargetID != "" && e.v.ConfigurationState == "valid"
		for _, f := range e.v.Findings {
			if f.Code != "runtime.mount_present" && f.Code != "permissions.not_requested" && !(f.Code == "permissions.metadata" && s.Permissions.State == "not_requested") && f.State != "passed" {
				ready = false
			}
		}
		e.v.MountRecoveryReady = ready
		reason := s.MountSafety.Reason
		if !slices.Contains([]string{"fstab", "namespace", "mount_table", "descendant_mount", "nonlocal_parent", "unsafe_parent", "unsafe_directory", "nonempty_directory", "unsafe_fstab", "preconditions"}, reason) {
			reason = "diagnostic_conditions"
		}
		state := "unknown"
		if ready {
			state = "passed"
			reason = "ready"
		}
		e.finding("recovery.mount_preconditions", "runtime", state, "Missing-mount execution preconditions: "+reason)
	}
	if s.Changed || ctx.Err() != nil {
		e.v.State, e.v.FunctionalState, e.v.ConfigurationState = "unknown", "unknown", "unknown"
		e.v.Error = "NFS mount/configuration changed during collection or collection was cancelled"
		e.v.MountRecoveryReady = false
	}
	if p.ExpectedState == "unmounted" && e.v.State == "normal" {
		e.v.FunctionalState = "skipped"
	}
	e.v.Limits = append(e.v.Limits, "SSH mount namespace only; TCP or RPC NULL success does not prove NFS data availability, write durability or client export authorization")
	return finish()
}
func (o NFSObserver) ValidateConfiguration(ctx context.Context, p core.ServiceProfile) (ConfigurationCheck, error) {
	v, err := o.Observe(ctx, p)
	r := ConfigurationCheck{State: v.ConfigurationState, Limits: v.Limits}
	for _, f := range v.Findings {
		if f.Area == "configuration" {
			r.Findings = append(r.Findings, f)
		}
	}
	return r, err
}
