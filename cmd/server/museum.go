package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"kiki-incident-ai/internal/codegen"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/museumworker"
)

type museumGroup struct {
	Name    string         `json:"name"`
	NodeIDs []string       `json:"node_ids"`
	Vars    map[string]any `json:"vars"`
}
type museumInventory struct {
	ID       string                    `json:"id"`
	Name     string                    `json:"name"`
	Revision int                       `json:"revision"`
	NodeIDs  []string                  `json:"node_ids"`
	Groups   []museumGroup             `json:"groups"`
	Vars     map[string]any            `json:"vars"`
	HostVars map[string]map[string]any `json:"host_vars"`
}
type museumVersion struct {
	Number    int                   `json:"number"`
	Entry     string                `json:"entry"`
	Files     []codegen.ProjectFile `json:"files"`
	SHA256    string                `json:"sha256"`
	Report    codegen.Report        `json:"report"`
	Published bool                  `json:"published"`
	CreatedAt time.Time             `json:"created_at"`
	Actor     string                `json:"actor"`
	Source    string                `json:"source"`
}
type museumAsset struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Engine      string          `json:"engine"`
	Versions    []museumVersion `json:"versions"`
	Archived    bool            `json:"archived"`
}
type museumTemplate struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	Revision     int            `json:"revision"`
	AssetID      string         `json:"asset_id"`
	AssetVersion int            `json:"asset_version"`
	InventoryID  string         `json:"inventory_id"`
	Vars         map[string]any `json:"vars"`
	Workspace    string         `json:"workspace"`
	RecoveryUnit string         `json:"recovery_unit,omitempty"`
}
type museumTarget struct {
	NodeID  string `json:"node_id"`
	Host    string `json:"host"`
	Address string `json:"address"`
	User    string `json:"user"`
	Port    int    `json:"port"`
}
type museumSnapshot struct {
	Template        museumTemplate   `json:"template"`
	Asset           museumAsset      `json:"asset"`
	Version         museumVersion    `json:"version"`
	Inventory       *museumInventory `json:"inventory,omitempty"`
	Targets         []museumTarget   `json:"targets"`
	PublicInventory map[string]any   `json:"inventory_data"`
	Fingerprint     string           `json:"fingerprint"`
	Image           string           `json:"runner_image"`
	LocalTest       bool             `json:"local_test"`
	Network         string           `json:"network"`
}
type museumJob struct {
	ProposedPolicy   string                    `json:"proposed_policy,omitempty"`
	AutoContinue     bool                      `json:"auto_continue,omitempty"`
	ApprovedEvidence time.Time                 `json:"approved_evidence,omitempty"`
	ID               string                    `json:"id"`
	IncidentID       string                    `json:"incident_id,omitempty"`
	IncidentUnit     string                    `json:"incident_unit,omitempty"`
	TemplateID       string                    `json:"template_id"`
	Fingerprint      string                    `json:"fingerprint"`
	Status           string                    `json:"status"`
	Snapshot         museumSnapshot            `json:"snapshot"`
	CreatedAt        time.Time                 `json:"created_at"`
	UpdatedAt        time.Time                 `json:"updated_at"`
	ApprovedAt       time.Time                 `json:"approved_at"`
	ApprovedBy       string                    `json:"approved_by"`
	Output           string                    `json:"output"`
	ExitCode         int                       `json:"exit_code"`
	PlanHash         string                    `json:"plan_hash,omitempty"`
	ApprovedPlanHash string                    `json:"approved_plan_hash,omitempty"`
	PlanApprovedBy   string                    `json:"plan_approved_by,omitempty"`
	PlanApprovedAt   *time.Time                `json:"plan_approved_at,omitempty"`
	PlanGeneratedAt  *time.Time                `json:"plan_generated_at,omitempty"`
	StateHash        string                    `json:"state_hash,omitempty"`
	PlanChanges      []museumPlanChange        `json:"plan_changes,omitempty"`
	RecoveryBefore   *museumServiceObservation `json:"recovery_before,omitempty"`
	RecoveryAfter    *museumServiceObservation `json:"recovery_after,omitempty"`
}
type museumPlanChange struct {
	Address string   `json:"address"`
	Actions []string `json:"actions"`
}
type museumData struct {
	WorkspaceOwners map[string]string `json:"workspace_owners"`
	Seal            string            `json:"seal"`
	Inventories     []museumInventory `json:"inventories"`
	Assets          []museumAsset     `json:"assets"`
	Templates       []museumTemplate  `json:"templates"`
	Jobs            []museumJob       `json:"jobs"`
}
type museumService struct {
	automation                             *automationSettings
	mu                                     sync.Mutex
	data                                   museumData
	path, work, image, network, knownHosts string
	workerSocket                           string
	enabled, localTest                     bool
	nodes                                  func() []core.NodeStatus
	creds                                  func(string) sshCredential
	drafts                                 *automationCodeService
	store                                  *core.Store
	runbooks                               *runbookService
	llm                                    *llmSettings
	ctx                                    context.Context
	busy                                   chan struct{}
	running                                map[string]context.CancelFunc
	pendingResults                         map[string]museumCompletion
	invoke                                 func(context.Context, museumJob, string) (string, int, []museumPlanChange, error)
	observeRemote                          func(context.Context, museumTarget, sshCredential, string, ...string) ([]byte, error)
}

var museumName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
var museumVar = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

func museumID() string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b[:])
}
func openMuseum(path string, store *core.Store, creds *sshCredentialStore, drafts *automationCodeService) (*museumService, error) {
	work, err := filepath.Abs(path + ".work")
	if err != nil {
		return nil, err
	}
	s := &museumService{path: path, work: path + ".work", image: os.Getenv("INCIDENT_MUSEUM_RUNNER_IMAGE"), network: os.Getenv("INCIDENT_MUSEUM_RUNNER_NETWORK"), enabled: os.Getenv("INCIDENT_MUSEUM_EXECUTION_ENABLED") == "true", localTest: os.Getenv("INCIDENT_MUSEUM_TEST_LOCAL") == "true", nodes: store.Nodes, creds: creds.get, drafts: drafts, ctx: context.Background(), busy: make(chan struct{}, museumworker.MaxParallelJobs), running: map[string]context.CancelFunc{}}
	s.work = work
	s.store = store
	s.workerSocket = os.Getenv("INCIDENT_MUSEUM_WORKER_SOCKET")
	s.knownHosts = os.Getenv("INCIDENT_MUSEUM_KNOWN_HOSTS_FILE")
	if s.knownHosts == "" {
		home, _ := os.UserHomeDir()
		s.knownHosts = filepath.Join(home, ".ssh", "known_hosts")
	}
	defaultKey := os.Getenv("INCIDENT_MUSEUM_DEFAULT_IDENTITY_FILE")
	readCred := s.creds
	s.creds = func(host string) sshCredential {
		c := readCred(host)
		if c.IdentityFile == "" && c.Password == "" {
			c.IdentityFile = defaultKey
		}
		return c
	}
	if s.network == "" {
		s.network = "none"
	}
	if s.network != "none" && s.network != "slirp4netns" {
		return nil, errors.New("Museum 워커 네트워크는 none 또는 slirp4netns만 지원합니다")
	}
	b, e := os.ReadFile(path)
	if e == nil {
		if e = json.Unmarshal(b, &s.data); e != nil {
			return nil, e
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	} else {
		s.data = museumData{Seal: museumID() + museumID(), Inventories: []museumInventory{}, Assets: []museumAsset{}, Templates: []museumTemplate{}, Jobs: []museumJob{}}
	}
	if len(s.data.Seal) != 64 {
		return nil, errors.New("Museum 승인 키가 올바르지 않습니다")
	}
	s.pendingResults = make(map[string]museumCompletion)
	recovered := false
	for i := range s.data.Jobs {
		j := &s.data.Jobs[i]
		if j.Status == "checking" || j.Status == "executing" {
			if !s.restoreCompletion(j) {
				j.Status = "interrupted"
				j.Output = "서버 재시작으로 실행 결과를 확인할 수 없습니다. 원격 상태를 먼저 확인하세요."
			}
			recovered = true
		}
	}
	if recovered {
		if e = s.write(s.data); e != nil {
			log.Printf("Museum 재시작 결과 저장 실패: %v", e)
		} else {
			for _, job := range s.data.Jobs {
				s.removeCompletion(job.ID)
			}
		}
	}
	return s, nil
}
func (s *museumService) write(v museumData) error {
	return writeMuseumJSON(s.path, v)
}

func writeMuseumJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".museum-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = protectSSHCredentialFile(f); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e == nil {
		e = closeErr
	}
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func (s *museumService) edit(fn func(*museumData) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, _ := json.Marshal(s.data)
	var next museumData
	if e := json.Unmarshal(b, &next); e != nil {
		return e
	}
	if e := fn(&next); e != nil {
		return e
	}
	if e := s.write(next); e != nil {
		return e
	}
	s.data = next
	return nil
}
func museumVars(vars map[string]any) error {
	b, _ := json.Marshal(vars)
	if len(b) > 16384 {
		return errors.New("변수는 16 KiB 이하여야 합니다")
	}
	var walk func(any, int) error
	walk = func(value any, depth int) error {
		if depth > 5 {
			return errors.New("변수 중첩이 너무 깊습니다")
		}
		switch v := value.(type) {
		case map[string]any:
			for k, x := range v {
				lower := strings.ToLower(k)
				if !museumVar.MatchString(k) || (strings.HasPrefix(lower, "ansible_") || strings.HasPrefix(lower, "museum_")) || strings.Contains(lower, "password") || strings.Contains(lower, "secret") || strings.Contains(lower, "token") || strings.Contains(lower, "private_key") || strings.Contains(lower, "api_key") || strings.Contains(lower, "access_key") || strings.Contains(lower, "credential") || lower == "hostvars" || lower == "groups" || lower == "inventory_file" {
					return fmt.Errorf("예약 변수·비밀값은 입력할 수 없습니다: %s", k)
				}
				if e := walk(x, depth+1); e != nil {
					return e
				}
			}
		case []any:
			for _, x := range v {
				if e := walk(x, depth+1); e != nil {
					return e
				}
			}
		case string:
			if strings.Contains(v, "{{") || strings.Contains(v, "{%") {
				return errors.New("일반 변수에서 Jinja 표현식은 지원하지 않습니다")
			}
		}
		return nil
	}
	return walk(vars, 0)
}
func (s *museumService) resolveInventory(v museumInventory) ([]museumTarget, map[string]any, error) {
	if len(v.NodeIDs) == 0 || len(v.NodeIDs) > 100 {
		return nil, nil, errors.New("등록 노드를 1~100대 선택하세요")
	}
	if len(v.Groups) > 30 {
		return nil, nil, errors.New("그룹은 최대 30개입니다")
	}
	if e := museumVars(v.Vars); e != nil {
		return nil, nil, e
	}
	registered := map[string]core.NodeStatus{}
	for _, n := range s.nodes() {
		if n.Registered {
			registered[n.NodeID] = n
		}
	}
	selected := map[string]bool{}
	targets := []museumTarget{}
	hosts := map[string]any{}
	children := map[string]any{}
	seenGroups := map[string]bool{}
	groupValues := map[string]map[string]any{}
	for _, id := range v.NodeIDs {
		n, ok := registered[id]
		if !ok || n.Address == "" || selected[id] || !regexp.MustCompile(`^[A-Za-z0-9_.-]+$`).MatchString(n.Host) {
			return nil, nil, errors.New("삭제·미등록·중복 노드 또는 주소 누락이 있습니다")
		}
		selected[id] = true
		c := s.creds(n.Host)
		if e := museumVars(v.HostVars[id]); e != nil {
			return nil, nil, e
		}
		vars := map[string]any{}
		for k, x := range v.HostVars[id] {
			vars[k] = x
		}
		vars["ansible_host"] = n.Address
		vars["ansible_port"] = c.port()
		if c.User != "" {
			vars["ansible_user"] = c.User
		}
		hosts[n.Host] = vars
		targets = append(targets, museumTarget{id, n.Host, n.Address, c.User, c.port()})
	}
	for id := range v.HostVars {
		if !selected[id] {
			return nil, nil, errors.New("host_vars는 선택된 노드만 참조할 수 있습니다")
		}
	}
	for _, g := range v.Groups {
		if !museumName.MatchString(g.Name) || g.Name == "all" || g.Name == "ungrouped" || seenGroups[g.Name] {
			return nil, nil, errors.New("그룹 이름 형식·중복을 확인하세요")
		}
		seenGroups[g.Name] = true
		if e := museumVars(g.Vars); e != nil {
			return nil, nil, e
		}
		members := map[string]any{}
		for _, id := range g.NodeIDs {
			if !selected[id] {
				return nil, nil, errors.New("그룹에 인벤토리 밖의 노드가 있습니다")
			}
			members[registered[id].Host] = map[string]any{}
			if groupValues[id] == nil {
				groupValues[id] = map[string]any{}
			}
			for k, value := range g.Vars {
				if prior, ok := groupValues[id][k]; ok {
					a, _ := json.Marshal(prior)
					b, _ := json.Marshal(value)
					if string(a) != string(b) {
						if _, override := v.HostVars[id][k]; !override {
							return nil, nil, fmt.Errorf("노드 %s의 그룹 변수 %s가 충돌합니다", registered[id].Host, k)
						}
					}
				}
				groupValues[id][k] = value
			}
		}
		children[g.Name] = map[string]any{"hosts": members, "vars": g.Vars}
	}
	return targets, map[string]any{"all": map[string]any{"hosts": hosts, "vars": v.Vars, "children": children}}, nil
}
func (s *museumService) snapshot(v museumData, id string) (museumSnapshot, error) {
	var t museumTemplate
	for _, x := range v.Templates {
		if x.ID == id {
			t = x
			break
		}
	}
	if t.ID == "" {
		return museumSnapshot{}, errors.New("작업 템플릿이 없습니다")
	}
	if e := museumVars(t.Vars); e != nil {
		return museumSnapshot{}, e
	}
	var a museumAsset
	var version museumVersion
	for _, x := range v.Assets {
		if x.ID == t.AssetID {
			a = x
			break
		}
	}
	if a.ID == "" || a.Archived {
		return museumSnapshot{}, errors.New("자산이 없거나 보관 중입니다")
	}
	for _, x := range a.Versions {
		if x.Number == t.AssetVersion {
			version = x
			break
		}
	}
	if version.Number == 0 || !version.Published || version.Report.Status == "invalid" {
		return museumSnapshot{}, errors.New("검토·게시된 자산 버전이 필요합니다")
	}
	a.Versions = nil
	snap := museumSnapshot{Template: t, Asset: a, Version: version, Targets: []museumTarget{}, Image: s.image, LocalTest: s.localTest, Network: s.network}
	if t.InventoryID != "" {
		for _, inv := range v.Inventories {
			if inv.ID == t.InventoryID {
				x := inv
				snap.Inventory = &x
				break
			}
		}
		if snap.Inventory == nil {
			return snap, errors.New("인벤토리를 찾을 수 없습니다")
		}
		targets, inv, e := s.resolveInventory(*snap.Inventory)
		if e != nil {
			return snap, e
		}
		snap.Targets, snap.PublicInventory = targets, inv
	} else if a.Engine != "opentofu" {
		return snap, errors.New("Ansible·Shell은 인벤토리가 필요합니다")
	}
	if t.RecoveryUnit != "" && (a.Engine == "opentofu" || !inspectUnitPattern.MatchString(t.RecoveryUnit) ||
		t.RecoveryUnit == liveDemoUnit || len(snap.Targets) != 1) {
		return snap, errors.New("복구 검증 서비스는 단일 노드의 Ansible·Shell systemd 서비스에만 지정할 수 있습니다")
	}
	mac := hmac.New(sha256.New, []byte(v.Seal))
	b, _ := json.Marshal(snap)
	_, _ = mac.Write(b)
	for _, n := range snap.Targets {
		c := s.creds(n.Host)
		b, _ := json.Marshal(c)
		_, _ = mac.Write(b)
		if c.IdentityFile != "" {
			key, e := os.ReadFile(c.IdentityFile)
			if e != nil {
				return snap, errors.New("SSH 키를 읽을 수 없습니다")
			}
			_, _ = mac.Write(key)
		}
	}
	if known, e := os.ReadFile(s.knownHosts); e == nil {
		_, _ = mac.Write(known)
	}
	snap.Fingerprint = hex.EncodeToString(mac.Sum(nil))
	return snap, nil
}
