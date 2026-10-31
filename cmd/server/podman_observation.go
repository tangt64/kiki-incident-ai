package main

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"kiki-incident-ai/internal/agent"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/service"
)

//go:embed podman_observe.py
var podmanReadScript string

// Typed conflicts let recovery wait without retrying collection/SSH failures.
var errServiceResourceObservationBusy = errors.New("resource observation already running")
var errServiceObservationCapacity = errors.New("service observation capacity reached")

type serviceObserver struct {
	recovery           *serviceRecoveryRuntime
	store              *core.Store
	credentials        *sshCredentialStore
	remote             liveDemoRemote
	probe              service.ProbeFunc
	mu                 sync.Mutex
	active             map[string]bool
	slots              chan struct{}
	waiting            []*serviceObservationWaiter
	resourceOrder      []string
	admissionSequence  uint64
	admissionGrants    []serviceObservationGrant
	resourceRejections uint64
	queueRejections    uint64
	queuedAdmissions   uint64
	maxAdmissionWait   time.Duration
	running            bool
	cursor             int
	lastRun            time.Time
	lastError          string
}

func (s *sshCredentialStore) serviceCredential(host, reference string) (sshCredential, error) {
	if s == nil {
		return sshCredential{}, errors.New("SSH credential store unavailable")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if reference != "" {
		v, ok := s.profiles[reference]
		if !ok {
			return sshCredential{}, errors.New("named SSH profile not found")
		}
		return v, nil
	}
	if name := s.assignments[host]; name != "" {
		v, ok := s.profiles[name]
		if !ok {
			return sshCredential{}, errors.New("assigned SSH profile not found")
		}
		return v, nil
	}
	v, ok := s.items[host]
	if !ok || v.User == "" {
		return sshCredential{}, errors.New("SSH credentials are not configured")
	}
	return v, nil
}

func quoteServiceArg(v string) string { return "'" + strings.ReplaceAll(v, "'", "'\"'\"'") + "'" }

func (s *serviceObserver) target(p core.ServiceProfile) (string, sshCredential, error) {
	if s.store.IsNodeRemoved(p.Resource.Host) {
		return "", sshCredential{}, errors.New("node was removed")
	}
	address := ""
	for _, n := range s.store.Nodes() {
		if n.Host == p.Resource.Host && n.Registered && executionAddressPattern.MatchString(n.Address) {
			address = n.Address
			break
		}
	}
	if address == "" {
		return "", sshCredential{}, errors.New("registered node address unavailable")
	}
	cred, err := s.credentials.serviceCredential(p.Resource.Host, p.CredentialProfile)
	if err != nil {
		return address, cred, err
	}
	if !sshUserPattern.MatchString(cred.User) {
		return address, cred, errors.New("invalid SSH user")
	}
	// Rootless ownership is explicit: no sudo fallback or implicit user switching.
	if p.Resource.Mode == "rootless" && cred.User != p.Resource.Owner {
		return address, cred, errors.New("rootless SSH user must match the container owner")
	}
	return address, cred, nil
}

func (s *serviceObserver) read(ctx context.Context, p core.ServiceProfile, address string, cred sshCredential) (service.PodmanSnapshot, error) {
	request := struct {
		Owner    string              `json:"owner"`
		Mode     string              `json:"mode"`
		Name     string              `json:"name"`
		Expected string              `json:"expected_state"`
		Checks   []core.ServiceCheck `json:"checks"`
	}{p.Resource.Owner, p.Resource.Mode, p.Resource.Name, p.ExpectedState, p.Checks}
	data, _ := json.Marshal(request)
	command := "python3 -c " + quoteServiceArg(podmanReadScript) + " " + quoteServiceArg(base64.StdEncoding.EncodeToString(data))
	if p.Resource.Mode == "rootful" && cred.User != "root" {
		command = "sudo -n -H -u root -- " + command
	}
	remote := s.remote
	if remote == nil {
		remote = runLiveDemoRemote
	}
	output, err := remote(ctx, address, cred, command)
	if err != nil || len(output) > 64*1024 {
		return service.PodmanSnapshot{}, errors.New("SSH observation failed")
	}
	var snapshot service.PodmanSnapshot
	if json.Unmarshal(output, &snapshot) != nil {
		return snapshot, errors.New("invalid Podman observation response")
	}
	return snapshot, nil
}

func (s *serviceObserver) inspect(ctx context.Context, id string) (core.ServiceObservation, error) {
	return s.inspectFor(ctx, id, "watch")
}
func (s *serviceObserver) inspectFor(ctx context.Context, id, purpose string) (core.ServiceObservation, error) {
	return s.inspectForAdmission(ctx, id, purpose, false, nil)
}

func (s *serviceObserver) inspectInteractive(ctx context.Context, id string) (core.ServiceObservation, error) {
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	return s.inspectForAdmission(ctx, id, "watch", true, nil)
}

func (s *serviceObserver) inspectForAdmission(ctx context.Context, id, purpose string, wait bool, check func(context.Context) error) (core.ServiceObservation, error) {
	p, ok := s.store.ServiceProfile(id)
	if !ok {
		return core.ServiceObservation{}, errors.New("service profile not found")
	}
	p, err := core.NormalizedServiceProfile(p)
	if err != nil {
		return core.ServiceObservation{}, err
	}
	if p.Resource.Kind != "podman-container" && p.Resource.Kind != "nfs-mount" && p.Resource.Kind != "nfs-export" && p.Resource.Kind != "rabbitmq-stream" {
		return core.ServiceObservation{}, errors.New("observation provider not implemented for this resource")
	}
	key := p.Resource.Key()
	admissionCheck := func(ctx context.Context) error {
		current, exists := s.store.ServiceProfile(id)
		if !exists || current.Version != p.Version {
			return core.ErrStaleServiceObservation
		}
		if check != nil {
			return check(ctx)
		}
		return nil
	}
	release, err := s.acquireObservation(ctx, key, wait, admissionCheck)
	if err != nil {
		return core.ServiceObservation{}, err
	}
	defer release()
	if err := ctx.Err(); err != nil {
		return core.ServiceObservation{}, err
	}
	if check != nil {
		if err := check(ctx); err != nil {
			return core.ServiceObservation{}, err
		}
	}
	// A profile edited/deleted while queued cannot dispatch its old SSH plan.
	currentProfile, exists := s.store.ServiceProfile(id)
	if !exists || currentProfile.Version != p.Version {
		return core.ServiceObservation{}, core.ErrStaleServiceObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	address, cred, targetErr := s.target(p)
	probe := s.probe
	if probe == nil {
		probe = service.ControllerProbe
	}
	reader := func(ctx context.Context, profile core.ServiceProfile) (service.PodmanSnapshot, error) {
		if targetErr != nil {
			return service.PodmanSnapshot{}, targetErr
		}
		return s.read(ctx, profile, address, cred)
	}
	nfsReader := func(ctx context.Context, profile core.ServiceProfile) (service.NFSSnapshot, error) {
		if targetErr != nil {
			return service.NFSSnapshot{}, targetErr
		}
		return s.readNFS(ctx, profile, address, cred)
	}
	rabbitReader := func(ctx context.Context, profile core.ServiceProfile) (service.RabbitMQSnapshot, error) {
		if targetErr != nil {
			return service.RabbitMQSnapshot{}, targetErr
		}
		return s.readRabbitMQ(ctx, profile, address, cred)
	}
	providers := map[string]service.Observer{
		"rabbitmq-stream":  service.RabbitMQObserver{Read: rabbitReader},
		"podman-container": service.PodmanObserver{Read: reader, Probe: probe},
		"nfs-mount":        service.NFSObserver{Read: nfsReader, Probe: probe},
		"nfs-export":       service.NFSObserver{Read: nfsReader, Probe: probe},
	}
	observer := providers[p.Resource.Kind]
	v, err := observer.Observe(ctx, p)
	if err != nil {
		return v, err
	}
	v.Address = address
	// A container replaced/stopped during functional probes cannot inherit the
	// old instance's positive result, including controller-side checks.
	if v.RuntimeVerified && v.ContainerID != "" && v.RuntimeState == "running" && len(v.Checks) > 0 {
		recheck := p
		recheck.Checks = nil
		current, e := reader(ctx, recheck)
		if e != nil || current.Error != "" || !current.RuntimeVerified || current.ContainerID != v.ContainerID || current.Status != v.RuntimeState || !current.StartedAt.Equal(v.StartedAt) || current.Owner != v.Owner || current.Rootless != (p.Resource.Mode == "rootless") || v.UID == nil || current.UID != *v.UID {
			v.State, v.FunctionalState, v.Error = "unknown", "unknown", "container identity or runtime changed during functional inspection"
		}
	}
	if ctx.Err() != nil {
		v.State, v.FunctionalState, v.Error = "unknown", "unknown", "service observation timed out or was cancelled"
		if v.ConfigurationState != "" {
			v.ConfigurationState = "unknown"
		}
	}
	if targetErr == nil {
		newAddress, newCred, e := s.target(p)
		if e != nil || newAddress != address || newCred != cred {
			return core.ServiceObservation{}, core.ErrStaleServiceObservation
		}
	}
	// A missing credential still produces a useful unknown observation for a
	// registered node; it must not be reported as a missing container.
	if address == "" {
		return v, errors.New("node is no longer registered")
	}
	v.CompletedAt = time.Now().UTC()
	v.Purpose = purpose
	v.Evidence = []core.Evidence{{Time: v.CompletedAt, Source: "service-observation", Message: fmt.Sprintf("profile=%s kind=%s owner=%s mode=%s resource=%s state=%s function=%s configuration=%s", v.ProfileID, v.Resource.Kind, v.Owner, v.Resource.Mode, v.Resource.Name, v.State, v.FunctionalState, v.ConfigurationState)}}
	if purpose == "dry-run" {
		current, ok := s.store.ServiceProfile(id)
		if !ok || current.Version != p.Version {
			return core.ServiceObservation{}, core.ErrStaleServiceObservation
		}
		// Detached evidence never feeds thresholds, grants, analysis or recovery history.
		return v, nil
	}
	return s.store.SaveServiceObservation(v)
}

// Periodic service reads use their own bounded round; they never extend the
// node/model/recovery loop. Requests on the same resource share a gate.
func (s *serviceObserver) runOnce(ctx context.Context) {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	s.running = true
	s.lastError = ""
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.running = false; s.lastRun = time.Now().UTC(); s.mu.Unlock() }()
	profiles := []core.ServiceProfile{}
	for _, p := range s.store.ServiceProfiles() {
		if p.ObservationEnabled && (p.Resource.Kind == "podman-container" || p.Resource.Kind == "nfs-mount" || p.Resource.Kind == "nfs-export" || p.Resource.Kind == "rabbitmq-stream") && !s.store.IsNodeRemoved(p.Resource.Host) {
			profiles = append(profiles, p)
		}
	}
	if len(profiles) == 0 {
		return
	}
	s.mu.Lock()
	start := s.cursor % len(profiles)
	count := len(profiles)
	if count > 8 {
		count = 8
	}
	s.cursor = (start + count) % len(profiles)
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	jobs := make(chan string, count)
	for n := 0; n < count; n++ {
		jobs <- profiles[(start+n)%len(profiles)].ID
	}
	close(jobs)
	var wg sync.WaitGroup
	for n := 0; n < 2; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				if ctx.Err() != nil {
					return
				}
				if _, err := s.inspectForAdmission(ctx, id, "watch", true, nil); err != nil {
					s.mu.Lock()
					s.lastError = err.Error()
					s.mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
}
func (s *serviceObserver) start(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	go func() {
		s.runOnce(ctx)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.runOnce(ctx)
			}
		}
	}()
}
func (s *serviceObserver) status() map[string]any {
	s.mu.Lock()
	state := map[string]any{"running": s.running, "last_run": s.lastRun, "last_error": s.lastError, "batch_limit": 8, "workers": 2, "active_observations": len(s.active), "waiting_observations": len(s.waiting), "waiting_limit": serviceObservationQueueLimit, "queued_admissions": s.queuedAdmissions, "max_admission_wait_ms": s.maxAdmissionWait.Milliseconds(), "admission_policy": "resource-round-robin", "resource_waiting_default": core.DefaultServiceResourceWaiting, "resource_waiting_max": core.MaxServiceResourceWaiting, "resource_rejections": s.resourceRejections, "queue_rejections": s.queueRejections}
	type resourceStatus struct {
		Key      string `json:"resource_key"`
		Active   bool   `json:"active"`
		Waiting  int    `json:"waiting"`
		Limit    int    `json:"waiting_limit"`
		Draining bool   `json:"draining"`
	}
	counts := map[string]*resourceStatus{}
	state["admission_sequence"] = s.admissionSequence
	state["recent_admissions"] = append([]serviceObservationGrant{}, s.admissionGrants...)
	for key := range s.active {
		counts[key] = &resourceStatus{Key: key, Active: true}
	}
	for _, w := range s.waiting {
		if counts[w.key] == nil {
			counts[w.key] = &resourceStatus{Key: w.key}
		}
		counts[w.key].Waiting++
	}
	s.mu.Unlock() // Never take a store lock while holding the admission mutex.
	resources := make([]resourceStatus, 0, len(counts))
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	limits := map[string]int{}
	if s.store != nil {
		limits = s.store.ServiceResourceWaitingLimits(keys)
	}
	for key, value := range counts {
		value.Limit = limits[key]
		if value.Limit == 0 {
			value.Limit = core.DefaultServiceResourceWaiting
		}
		value.Draining = value.Waiting > value.Limit
		resources = append(resources, *value)
	}
	sort.Slice(resources, func(i, j int) bool { return resources[i].Key < resources[j].Key })
	state["resources"] = resources
	return state
}

func (s *serviceObserver) nodeEvidence(host string) agent.NodeObservation {
	result := agent.NodeObservation{ServiceState: ""}
	diagnostics := 0
	for _, v := range s.store.LatestServiceObservations(host) {
		state := v.State
		functional := v.FunctionalState
		if time.Since(v.CompletedAt) > 3*time.Minute {
			state = "unknown"
			functional = "unknown"
		}
		severity := "normal"
		switch state {
		case "missing", "stopped", "unhealthy":
			severity = "critical"
		case "unknown", "starting":
			severity = "unknown"
		}
		if result.ServiceState == "" || severity == "critical" || severity == "unknown" && result.ServiceState == "normal" {
			result.ServiceState = severity
		}
		result.Evidence = append(result.Evidence, core.Evidence{Time: v.CompletedAt, Source: "service-observation", Message: fmt.Sprintf("profile=%s kind=%s owner=%s mode=%s resource=%s state=%s function=%s configuration=%s", v.ProfileID, v.Resource.Kind, v.Owner, v.Resource.Mode, v.Resource.Name, state, functional, v.ConfigurationState)})
		if !v.Stale && v.Error == "" {
			for _, finding := range v.Findings {
				if diagnostics >= 12 {
					break
				}
				if finding.State == "failed" || finding.State == "unknown" {
					result.Evidence = append(result.Evidence, core.Evidence{Time: v.CompletedAt, Source: "service-observation", Message: fmt.Sprintf("profile=%s diagnostic=%s area=%s state=%s: %s", v.ProfileID, finding.Code, finding.Area, finding.State, finding.Detail)})
					diagnostics++
				}
			}
		}
	}
	return result
}
