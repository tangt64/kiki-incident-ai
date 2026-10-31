package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var profileID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
var containerName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}$`)
var executionUser = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$`)

// Resource identity includes the owner. Two users' identically named rootless
// containers must never share observations, approvals or recovery locks.
type ResourceRef struct {
	Host      string `json:"host"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Mode      string `json:"mode,omitempty"`
	Owner     string `json:"owner,omitempty"`
	Namespace string `json:"namespace,omitempty"` // RabbitMQ vhost; omitted for existing resource identities
	Scope     string `json:"scope,omitempty"`     // Derived broker context; omitted for existing resources
}

func (r ResourceRef) Validate() error {
	if r.Kind != "rabbitmq-stream" && (r.Namespace != "" || r.Scope != "") {
		return errors.New("resource namespace is not supported for this kind")
	}
	if r.Host == "" || len(r.Host) > 253 || strings.ContainsAny(r.Host, " /\\\t\r\n?#@:") || r.Name == "" || len(r.Name) > 512 || strings.ContainsAny(r.Name, "\x00\r\n") {
		return errors.New("resource host and name required")
	}
	switch r.Kind {
	case "rabbitmq-stream":
		if !validRabbitMQName(r.Name) || !validRabbitMQName(r.Namespace) || !rabbitMQScope.MatchString(r.Scope) || r.Mode != "" || r.Owner != "" {
			return errors.New("RabbitMQ requires exact queue/vhost without a container execution owner")
		}
	case "podman-container":
		if !containerName.MatchString(r.Name) {
			return errors.New("Podman requires an exact container name or ID")
		}
		if r.Mode != "rootless" && r.Mode != "rootful" {
			return errors.New("Podman requires an explicit rootless/rootful mode")
		}
		if !executionUser.MatchString(r.Owner) || r.Mode == "rootless" && r.Owner == "root" || r.Mode == "rootful" && r.Owner != "root" {
			return errors.New("resource owner does not match runtime mode")
		}
	case "systemd-service":
		if r.Mode != "" || !executionUser.MatchString(r.Owner) {
			return errors.New("service execution owner required")
		}
	case "nfs-mount", "nfs-export":
		if !validNFSPath(r.Name) {
			return errors.New("NFS resource requires a canonical absolute path")
		}
		if r.Mode != "" || r.Owner != "" {
			return errors.New("NFS filesystem identity does not use a runtime user")
		}
	default:
		return errors.New("unsupported resource kind")
	}
	return nil
}
func (r ResourceRef) Key() string {
	b, _ := json.Marshal(r)
	sum := sha256.Sum256(b)
	return "resource-" + hex.EncodeToString(sum[:])
}

type ServiceCheck struct {
	Kind           string `json:"kind"`
	From           string `json:"from"`
	Address        string `json:"address,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}
type RecoveryPolicy struct {
	Enabled               bool     `json:"enabled"`
	AllowedActions        []string `json:"allowed_actions,omitempty"`
	FailureThreshold      int      `json:"failure_threshold"`
	CooldownSeconds       int      `json:"cooldown_seconds"`
	MaxAttempts           int      `json:"max_attempts"`
	VerifyTimeoutSeconds  int      `json:"verify_timeout_seconds"`
	VerifyIntervalSeconds int      `json:"verify_interval_seconds"`
}

const DefaultServiceResourceWaiting = 2
const MaxServiceResourceWaiting = 4

// Admission is shared by all profiles identifying the same resource. It never
// grants execution privileges or changes recovery thresholds/attempt budgets.
type ServiceAdmissionPolicy struct {
	MaxWaiting int `json:"max_waiting"`
}

func (p ServiceAdmissionPolicy) WaitingLimit() int {
	if p.MaxWaiting == 0 {
		return DefaultServiceResourceWaiting
	}
	if p.MaxWaiting < 1 || p.MaxWaiting > MaxServiceResourceWaiting {
		return 1 // Loaded invalid legacy input cannot remove the hard limit.
	}
	return p.MaxWaiting
}

type ServiceProfile struct {
	Goal                *ServiceGoal           `json:"goal,omitempty"`
	RabbitMQ            *RabbitMQProfile       `json:"rabbitmq,omitempty"`
	Admission           ServiceAdmissionPolicy `json:"admission"`
	NFS                 *NFSProfile            `json:"nfs,omitempty"`
	ObservationEnabled  bool                   `json:"observation_enabled"`
	StartupGraceSeconds int                    `json:"startup_grace_seconds,omitempty"`
	HealthMaxAgeSeconds int                    `json:"health_max_age_seconds,omitempty"`
	ID                  string                 `json:"id"`
	Name                string                 `json:"name"`
	Resource            ResourceRef            `json:"resource"`
	CredentialProfile   string                 `json:"credential_profile,omitempty"`
	Manager             string                 `json:"manager"`
	Mode                string                 `json:"mode"`
	ExpectedState       string                 `json:"expected_state"`
	Checks              []ServiceCheck         `json:"checks,omitempty"`
	Dependencies        []string               `json:"dependencies,omitempty"`
	Recovery            RecoveryPolicy         `json:"recovery"`
	Version             string                 `json:"version"`
	UpdatedAt           time.Time              `json:"updated_at"`
}

func (v *ServiceProfile) normalize() error {
	if v.Resource.Kind == "rabbitmq-stream" && v.RabbitMQ != nil {
		if err := v.RabbitMQ.normalize(); err != nil {
			return err
		}
		v.Resource.Scope = v.RabbitMQ.ResourceScope()
	}
	if !profileID.MatchString(v.ID) || strings.TrimSpace(v.Name) == "" || len([]rune(v.Name)) > 100 {
		return errors.New("profile ID and name required")
	}
	if err := v.Resource.Validate(); err != nil {
		return err
	}
	if v.Admission.MaxWaiting < 0 || v.Admission.MaxWaiting > MaxServiceResourceWaiting {
		return errors.New("resource admission max_waiting must be 1..4 (0 uses default 2)")
	}
	v.Admission.MaxWaiting = v.Admission.WaitingLimit()
	if v.CredentialProfile != "" && !profileID.MatchString(v.CredentialProfile) {
		return errors.New("invalid credential profile reference")
	}
	if v.Mode == "" {
		v.Mode = "observe"
	}
	if v.Mode != "observe" && v.Mode != "autonomous" {
		return errors.New("unsupported service profile mode")
	}
	if v.Mode == "observe" && (v.Recovery.Enabled || len(v.Recovery.AllowedActions) > 0) {
		return errors.New("observation profiles cannot enable recovery")
	}
	if v.Mode == "autonomous" && (!v.Recovery.Enabled || !v.ObservationEnabled || (v.Resource.Kind != "podman-container" && v.Resource.Kind != "nfs-mount" && v.Resource.Kind != "rabbitmq-stream") || len(v.Recovery.AllowedActions) == 0) {
		return errors.New("autonomous recovery requires explicit enablement, a supported observer and allowed actions")
	}
	seenActions := map[string]bool{}
	for _, action := range v.Recovery.AllowedActions {
		if ((v.Resource.Kind == "nfs-mount" && action != "mount") || (v.Resource.Kind == "rabbitmq-stream" && action != "add_replica") || (v.Resource.Kind != "nfs-mount" && v.Resource.Kind != "rabbitmq-stream" && action != "start" && action != "restart")) || seenActions[action] {
			return errors.New("only distinct provider-supported actions are allowed")
		}
		seenActions[action] = true
	}
	if strings.HasPrefix(v.Resource.Kind, "nfs-") {
		if v.NFS != nil {
			if err := v.NFS.normalize(v.Resource.Kind); err != nil {
				return err
			}
		} else if v.ObservationEnabled {
			return errors.New("NFS observation requires an explicit NFS policy")
		}
		for _, check := range v.Checks {
			if check.Kind != "tcp" {
				return errors.New("NFS extra checks currently support TCP only")
			}
		}
	} else if v.NFS != nil {
		return errors.New("NFS policy does not match resource kind")
	}
	if v.Resource.Kind == "rabbitmq-stream" {
		if v.RabbitMQ == nil || len(v.Checks) != 0 {
			return errors.New("RabbitMQ requires an explicit policy and uses native replica/offset checks")
		}
	} else if v.RabbitMQ != nil {
		return errors.New("RabbitMQ policy does not match resource kind")
	}
	if v.ObservationEnabled && v.Resource.Kind != "podman-container" && v.Resource.Kind != "nfs-mount" && v.Resource.Kind != "nfs-export" && v.Resource.Kind != "rabbitmq-stream" {
		return errors.New("no observation provider for this resource kind")
	}
	if v.StartupGraceSeconds == 0 {
		v.StartupGraceSeconds = 30
	}
	if v.HealthMaxAgeSeconds == 0 {
		v.HealthMaxAgeSeconds = 300
	}
	if v.StartupGraceSeconds < 0 || v.StartupGraceSeconds > 3600 || v.HealthMaxAgeSeconds < 1 || v.HealthMaxAgeSeconds > 3600 {
		return errors.New("invalid startup grace or health freshness limit")
	}
	if v.Manager == "" {
		v.Manager = "direct"
	}
	if v.Manager != "direct" && v.Manager != "systemd-user" && v.Manager != "systemd-system" {
		return errors.New("unsupported service manager")
	}
	if v.Manager == "systemd-user" && (v.Resource.Owner == "" || v.Resource.Owner == "root") {
		return errors.New("user service manager requires a non-root owner")
	}
	if v.Manager == "systemd-system" && v.Resource.Owner != "root" {
		return errors.New("system service manager requires the root owner")
	}
	if (strings.HasPrefix(v.Resource.Kind, "nfs-") || v.Resource.Kind == "rabbitmq-stream") && v.Manager != "direct" {
		return errors.New("NFS and RabbitMQ profile management is direct")
	}
	if v.ExpectedState == "" {
		v.ExpectedState = "running"
		if v.Resource.Kind == "nfs-mount" {
			v.ExpectedState = "mounted"
		}
		if v.Resource.Kind == "nfs-export" {
			v.ExpectedState = "present"
		}
		if v.Resource.Kind == "rabbitmq-stream" {
			v.ExpectedState = "replicated"
		}
	}
	validState := (v.Resource.Kind == "podman-container" || v.Resource.Kind == "systemd-service") && (v.ExpectedState == "running" || v.ExpectedState == "stopped") || v.Resource.Kind == "nfs-mount" && (v.ExpectedState == "mounted" || v.ExpectedState == "unmounted") || v.Resource.Kind == "nfs-export" && v.ExpectedState == "present" || v.Resource.Kind == "rabbitmq-stream" && v.ExpectedState == "replicated"
	if !validState {
		return errors.New("unsupported expected state")
	}
	if v.Mode == "autonomous" && v.Resource.Kind == "podman-container" && (v.Manager != "direct" || v.ExpectedState != "running" || len(v.Checks) == 0) {
		return errors.New("Podman recovery requires a direct manager, expected running state and explicit functional checks")
	}
	if v.Mode == "autonomous" && v.Resource.Kind == "nfs-mount" {
		if err := validateNFSMountRecovery(*v); err != nil {
			return err
		}
	}
	if v.Recovery.VerifyTimeoutSeconds == 0 {
		v.Recovery.VerifyTimeoutSeconds = 90
	}
	if v.Recovery.VerifyIntervalSeconds == 0 {
		v.Recovery.VerifyIntervalSeconds = 3
	}
	if v.Recovery.VerifyTimeoutSeconds < 5 || v.Recovery.VerifyTimeoutSeconds > 300 || v.Recovery.VerifyIntervalSeconds < 1 || v.Recovery.VerifyIntervalSeconds > 30 || v.Recovery.VerifyIntervalSeconds*2 >= v.Recovery.VerifyTimeoutSeconds || v.Mode == "autonomous" && v.Resource.Kind == "podman-container" && v.StartupGraceSeconds >= v.Recovery.VerifyTimeoutSeconds {
		return errors.New("invalid recovery verification timeout or interval")
	}
	if v.Recovery.FailureThreshold == 0 {
		v.Recovery.FailureThreshold = 3
	}
	if v.Recovery.CooldownSeconds == 0 {
		v.Recovery.CooldownSeconds = 300
	}
	if v.Recovery.MaxAttempts == 0 {
		v.Recovery.MaxAttempts = 1
	}
	if v.Recovery.FailureThreshold < 1 || v.Recovery.FailureThreshold > 100 || v.Recovery.CooldownSeconds < 1 || v.Recovery.CooldownSeconds > 86400 || v.Recovery.MaxAttempts < 1 || v.Recovery.MaxAttempts > 10 {
		return errors.New("invalid recovery limits")
	}
	if len(v.Checks) > 16 || len(v.Dependencies) > 32 {
		return errors.New("profile check/dependency limit exceeded")
	}
	for i := range v.Checks {
		c := &v.Checks[i]
		if c.TimeoutSeconds == 0 {
			c.TimeoutSeconds = 5
		}
		if c.TimeoutSeconds < 1 || c.TimeoutSeconds > 30 || (c.From != "node" && c.From != "controller") {
			return errors.New("check requires a viewpoint and a 1..30 second timeout")
		}
		switch c.Kind {
		case "runtime-health":
			if c.Address != "" || v.Resource.Kind != "podman-container" || c.From != "node" {
				return errors.New("runtime health requires a Podman resource")
			}
		case "http":
			u, err := url.Parse(c.Address)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				return errors.New("HTTP probe requires a URL without credentials, query or fragment")
			}
			if strings.ContainsAny(c.Address, "\r\n\x00") || len(c.Address) > 2048 {
				return errors.New("invalid HTTP probe address")
			}
		case "tcp":
			host, port, err := net.SplitHostPort(c.Address)
			n, portErr := strconv.Atoi(port)
			if err != nil || host == "" || portErr != nil || n < 1 || n > 65535 || strings.ContainsAny(host, " /\\\t\r\n\x00") {
				return errors.New("TCP probe requires host:port")
			}
		default:
			return errors.New("unsupported check kind")
		}
	}
	return v.validateGoal()
}

// NormalizedServiceProfile validates a detached copy, including loaded legacy
// profiles. It neither saves settings nor changes approval/version metadata.
func NormalizedServiceProfile(v ServiceProfile) (ServiceProfile, error) {
	v = cloneProfile(v)
	err := v.normalize()
	return v, err
}

func cloneProfile(v ServiceProfile) ServiceProfile {
	if v.Goal != nil {
		g := *v.Goal
		g.SuccessConditions = append([]string(nil), g.SuccessConditions...)
		g.AllowedActions = append([]string(nil), g.AllowedActions...)
		v.Goal = &g
	}
	v.RabbitMQ = cloneRabbitMQProfile(v.RabbitMQ)
	v.NFS = cloneNFSProfile(v.NFS)
	v.Checks = append([]ServiceCheck(nil), v.Checks...)
	v.Dependencies = append([]string(nil), v.Dependencies...)
	v.Recovery.AllowedActions = append([]string(nil), v.Recovery.AllowedActions...)
	return v
}
func (s *Store) ServiceProfiles() []ServiceProfile {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ServiceProfile, len(s.state.ServiceProfiles))
	for i, v := range s.state.ServiceProfiles {
		out[i] = cloneProfile(v)
	}
	return out
}

// Aliases cannot multiply queue capacity. The most restrictive saved policy
// wins, including observation-disabled aliases that remain manually callable.
func (s *Store) ServiceResourceWaitingLimit(key string) int {
	return s.ServiceResourceWaitingLimits([]string{key})[key]
}

// Resolve a status snapshot in one bounded pass, without cloning 500 profiles
// or rescanning the store for each of the up to 18 active/queued resources.
func (s *Store) ServiceResourceWaitingLimits(keys []string) map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	limits, found := map[string]int{}, map[string]bool{}
	for _, key := range keys {
		limits[key] = DefaultServiceResourceWaiting
	}
	for _, p := range s.state.ServiceProfiles {
		key := p.Resource.Key()
		if limit, selected := limits[key]; selected {
			n := p.Admission.WaitingLimit()
			if !found[key] || n < limit {
				limits[key] = n
			}
			found[key] = true
		}
	}
	return limits
}

var ErrServiceProfileConflict = errors.New("service profile changed since review")

type ServiceProfileCondition struct {
	ExpectedVersion string
	CreateOnly      bool
}

func (s *Store) SaveServiceProfile(v ServiceProfile, conditions ...ServiceProfileCondition) (ServiceProfile, error) {
	v = cloneProfile(v)
	if err := v.normalize(); err != nil {
		return ServiceProfile{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	registered := false
	for _, n := range s.state.RegisteredNodes {
		if n.Host == v.Resource.Host && n.Address != "" {
			registered = true
			break
		}
	}
	if !registered || s.state.RemovedNodes[v.Resource.Host] {
		return ServiceProfile{}, errors.New("profile requires a registered node with an address")
	}
	old := append([]ServiceProfile(nil), s.state.ServiceProfiles...)
	index := -1
	graph := map[string][]string{}
	for i, p := range old {
		if v.Mode == "autonomous" && p.Mode == "autonomous" && p.ID != v.ID && p.Resource == v.Resource {
			return ServiceProfile{}, errors.New("resource already has an autonomous profile")
		}
		graph[p.ID] = p.Dependencies
		if p.ID == v.ID {
			index = i
		}
	}
	if len(conditions) > 0 {
		c := conditions[0]
		if c.CreateOnly && index >= 0 || !c.CreateOnly && (index < 0 || c.ExpectedVersion == "" || old[index].Version != c.ExpectedVersion) {
			return ServiceProfile{}, ErrServiceProfileConflict
		}
	}
	if v.Mode == "autonomous" && len(s.state.ServiceRecoveryBudgets) >= 4096 {
		if _, exists := s.state.ServiceRecoveryBudgets[v.Resource.Key()]; !exists {
			return ServiceProfile{}, errors.New("service recovery ledger capacity reached")
		}
	}
	if index < 0 && len(old) >= 500 {
		return ServiceProfile{}, errors.New("service profile limit reached")
	}
	graph[v.ID] = v.Dependencies
	for _, id := range v.Dependencies {
		if _, ok := graph[id]; !ok {
			return ServiceProfile{}, errors.New("dependency profile not found")
		}
	}
	visiting, visited := map[string]bool{}, map[string]bool{}
	var visit func(string) bool
	visit = func(id string) bool {
		if visiting[id] {
			return false
		}
		if visited[id] {
			return true
		}
		visiting[id] = true
		for _, next := range graph[id] {
			if !visit(next) {
				return false
			}
		}
		visiting[id] = false
		visited[id] = true
		return true
	}
	if !visit(v.ID) {
		return ServiceProfile{}, errors.New("cyclic service dependency")
	}
	v.Version = ""
	v.UpdatedAt = time.Time{}
	b, _ := json.Marshal(v)
	hash := sha256.Sum256(b)
	v.Version = hex.EncodeToString(hash[:])
	v.UpdatedAt = time.Now().UTC()
	oldGrants := s.state.ServiceRecoveryGrants
	if index < 0 || old[index].Version != v.Version {
		s.revokeServiceGrantsLocked(v.ID, "profile revision changed")
	}
	if index < 0 {
		s.state.ServiceProfiles = append(append([]ServiceProfile(nil), old...), v)
	} else {
		s.state.ServiceProfiles = append([]ServiceProfile(nil), old...)
		s.state.ServiceProfiles[index] = v
	}
	if err := s.save(); err != nil {
		s.state.ServiceProfiles = old
		s.state.ServiceRecoveryGrants = oldGrants
		return ServiceProfile{}, err
	}
	return cloneProfile(v), nil
}
func (s *Store) DeleteServiceProfile(id string, expectedVersions ...string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.state.ServiceProfiles
	index := -1
	for i, v := range old {
		if v.ID == id {
			index = i
		}
		for _, dep := range v.Dependencies {
			if dep == id {
				return errors.New("profile is referenced by another service")
			}
		}
	}
	if index < 0 {
		return errors.New("service profile not found")
	}
	if len(expectedVersions) > 0 && (expectedVersions[0] == "" || old[index].Version != expectedVersions[0]) {
		return ErrServiceProfileConflict
	}
	s.state.ServiceProfiles = append(append([]ServiceProfile(nil), old[:index]...), old[index+1:]...)
	oldGrants := s.state.ServiceRecoveryGrants
	s.revokeServiceGrantsLocked(id, "profile deleted")
	if err := s.save(); err != nil {
		s.state.ServiceProfiles = old
		s.state.ServiceRecoveryGrants = oldGrants
		return err
	}
	return nil
}
