package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"kiki-incident-ai/internal/core"
)

type diskUsage struct {
	Total uint64 `json:"total_bytes"`
	Free  uint64 `json:"free_bytes"`
}
type storageContextKey struct{}

func storageContext(ctx context.Context, s *storageService) context.Context {
	if s == nil {
		return ctx
	}
	return context.WithValue(ctx, storageContextKey{}, s)
}
func storageFromContext(ctx context.Context) *storageService {
	s, _ := ctx.Value(storageContextKey{}).(*storageService)
	return s
}

type storagePolicy struct {
	Enabled        bool     `json:"enabled"`
	WarnPercent    int      `json:"warn_percent"`
	CleanPercent   int      `json:"clean_percent"`
	StopPercent    int      `json:"stop_percent"`
	MinFreeMiB     int      `json:"min_free_mib"`
	TempDays       int      `json:"temp_days"`
	OutputDays     int      `json:"output_days"`
	ExpireOutputs  bool     `json:"expire_outputs"`
	JournalEnabled bool     `json:"journal_enabled"`
	Hosts          []string `json:"hosts"`
	JournalMiB     int      `json:"journal_mib"`
	JournalDays    int      `json:"journal_days"`
}
type storageRecord struct {
	At      time.Time `json:"at"`
	Host    string    `json:"host"`
	Actor   string    `json:"actor"`
	State   string    `json:"state"`
	Message string    `json:"message"`
	Before  diskUsage `json:"before"`
	After   diskUsage `json:"after"`
	Freed   int64     `json:"freed_bytes"`
	Files   int       `json:"files"`
	Outputs int       `json:"outputs"`
	Errors  []string  `json:"errors,omitempty"`
}
type storageDisk struct {
	Policy  storagePolicy   `json:"policy"`
	History []storageRecord `json:"history"`
}
type storageService struct {
	mu          sync.Mutex
	nodeMu      sync.Mutex
	path, root  string
	disk        storageDisk
	store       *core.Store
	active      map[string]bool
	measure     func(string) (diskUsage, error)
	last        diskUsage
	checked     time.Time
	checkError  string
	credentials *sshCredentialStore
	activities  *agentActivityRegistry
	remote      liveDemoRemote
}

func openStorage(path string, store *core.Store) (*storageService, error) {
	abs, err := filepath.Abs(path + ".work")
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(abs, 0700); err != nil {
		return nil, err
	}
	root, err := filepath.EvalSymlinks(abs)
	if err != nil || root != abs {
		return nil, errors.New("managed work directory must not contain symlinks")
	}
	s := &storageService{path: path + ".storage.json", root: root, store: store, active: map[string]bool{}, measure: diskSpace, remote: runLiveDemoRemote,
		disk: storageDisk{Policy: storagePolicy{Enabled: true, WarnPercent: 20, CleanPercent: 10, StopPercent: 5, MinFreeMiB: 256, TempDays: 7, OutputDays: 30, JournalMiB: 256, JournalDays: 7, Hosts: []string{}}, History: []storageRecord{}}}
	b, e := os.ReadFile(s.path)
	if e == nil {
		if e = json.Unmarshal(b, &s.disk); e != nil {
			return nil, e
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	if e := validStoragePolicy(s.disk.Policy); e != nil {
		return nil, e
	}
	s.refreshLocked()
	return s, nil
}
func validStoragePolicy(p storagePolicy) error {
	if p.StopPercent < 1 || p.CleanPercent <= p.StopPercent || p.WarnPercent <= p.CleanPercent || p.WarnPercent > 50 || p.MinFreeMiB < 64 || p.MinFreeMiB > 10240 || p.TempDays < 1 || p.TempDays > 365 || p.OutputDays < 7 || p.OutputDays > 3650 || p.JournalMiB < 128 || p.JournalMiB > 10240 || p.JournalDays < 1 || p.JournalDays > 365 || len(p.Hosts) > 100 {
		return errors.New("임계값은 중지 < 정리 < 경고 순서이며 보관 기간·용량의 허용 범위를 확인하세요")
	}
	if p.JournalEnabled && len(p.Hosts) == 0 {
		return errors.New("등록 노드 journal 자동 정리에는 명시적인 허용 노드가 필요합니다")
	}
	return nil
}
func (s *storageService) validate(p storagePolicy) error {
	if err := validStoragePolicy(p); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, host := range p.Hosts {
		found := false
		for _, node := range s.store.Nodes() {
			if node.Registered && node.Host == host && executionAddressPattern.MatchString(node.Address) {
				found = true
			}
		}
		if !found || seen[host] {
			return errors.New("journal 정리 대상은 주소가 등록된 실제 노드이며 중복될 수 없습니다")
		}
		seen[host] = true
	}
	if p.JournalEnabled && len(p.Hosts) == 0 {
		return errors.New("등록 노드 journal 자동 정리에는 명시적인 허용 노드가 필요합니다")
	}
	return nil
}
func (s *storageService) saveLocked() error {
	b, err := json.Marshal(s.disk)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), ".storage-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), s.path)
	}
	return err
}
func (s *storageService) refreshLocked() {
	s.last = diskUsage{}
	u, err := s.measure(s.root)
	s.checked = time.Now().UTC()
	s.checkError = ""
	if err != nil || u.Total == 0 {
		s.checkError = "저장 공간 측정 실패"
		if err != nil {
			s.checkError += ": " + err.Error()
		}
		return
	}
	s.last = u
}
func storageLevel(u diskUsage, p storagePolicy) string {
	if u.Total == 0 {
		return "unknown"
	}
	pct := float64(u.Free) * 100 / float64(u.Total)
	if pct < float64(p.StopPercent) || u.Free < uint64(p.MinFreeMiB)*1048576 {
		return "critical"
	}
	if pct < float64(p.CleanPercent) {
		return "cleanup"
	}
	if pct < float64(p.WarnPercent) {
		return "warning"
	}
	return "normal"
}
func (s *storageService) guard() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.checked) > 30*time.Second {
		s.refreshLocked()
	}
	if s.checkError != "" {
		return errors.New(s.checkError + " · 저장 공간 정책에서 상태를 확인하세요")
	}
	if storageLevel(s.last, s.disk.Policy) == "critical" {
		return errors.New("디스크 여유 공간 임계 상태 · 신규 설치·런북 작업 보류 · 설정의 저장 공간·보관 정책에서 정리 후 재점검하세요")
	}
	return nil
}

// An explicit completed marker is required. Crash leftovers without a marker
// remain protected because a remote process might still be using them.
func (s *storageService) workspace(prefix string, contexts ...context.Context) (string, func(), error) {
	if s == nil {
		dir, err := os.MkdirTemp("", "kiki-"+prefix+"-*")
		return dir, func() {
			if err == nil {
				_ = os.RemoveAll(dir)
			}
		}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	if s.checkError != "" {
		return "", nil, errors.New(s.checkError)
	}
	if storageLevel(s.last, s.disk.Policy) == "critical" {
		return "", nil, errors.New("디스크 여유 공간 임계 상태 · 신규 임시 작업 생성 보류")
	}
	dir, err := os.MkdirTemp(s.root, "job-"+prefix+"-*")
	if err != nil {
		return "", nil, err
	}
	s.active[dir] = true
	return dir, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(contexts) > 0 && contexts[0].Err() != nil {
			// A cancelled SSH client does not prove that the remote work stopped.
			delete(s.active, dir)
			return
		}
		// Mark only after command completion; unknown directories are never swept.
		if err := os.WriteFile(filepath.Join(dir, ".completed"), []byte(time.Now().UTC().Format(time.RFC3339Nano)), 0600); err != nil {
			log.Printf("workspace completion marker: %v", err)
		}
		if safeWorkspace(s.root, dir) == nil {
			_ = os.RemoveAll(dir)
		}
		delete(s.active, dir)
	}, nil
}
func safeWorkspace(root, dir string) error {
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || resolved != root || filepath.Dir(dir) != root || !strings.HasPrefix(filepath.Base(dir), "job-") {
		return errors.New("untrusted workspace path")
	}
	return filepath.WalkDir(dir, func(path string, item os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if item.Type()&os.ModeSymlink != 0 {
			return errors.New("workspace symlink protected")
		}
		return nil
	})
}

type storageCandidate struct {
	Name      string    `json:"name"`
	Bytes     int64     `json:"bytes"`
	Completed time.Time `json:"completed_at"`
}

func (s *storageService) candidatesLocked() ([]storageCandidate, error) {
	rows := []storageCandidate{}
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return rows, err
	}
	for _, item := range entries {
		path := filepath.Join(s.root, item.Name())
		if !item.IsDir() || s.active[path] || safeWorkspace(s.root, path) != nil {
			continue
		}
		marker := filepath.Join(path, ".completed")
		info, err := os.Lstat(marker)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 128 {
			continue
		}
		b, err := os.ReadFile(marker)
		if err != nil {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, string(b))
		if err != nil || time.Since(at) < time.Duration(s.disk.Policy.TempDays)*24*time.Hour {
			continue
		}
		var size int64
		if err := filepath.WalkDir(path, func(_ string, e os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !e.IsDir() {
				f, err := e.Info()
				if err != nil {
					return err
				}
				size += f.Size()
			}
			return nil
		}); err != nil {
			return rows, err
		}
		rows = append(rows, storageCandidate{item.Name(), size, at})
	}
	return rows, nil
}
func (s *storageService) status() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	candidates, err := s.candidatesLocked()
	var eligible int64
	for _, c := range candidates {
		eligible += c.Bytes
	}
	outputs, outputBytes, outputErr := s.store.RetainRunOutput(time.Now().AddDate(0, 0, -s.disk.Policy.OutputDays), false)
	if !s.disk.Policy.ExpireOutputs {
		outputs = 0
		outputBytes = 0
	}
	var errors []string
	for _, e := range []error{err, outputErr} {
		if e != nil {
			errors = append(errors, e.Error())
		}
	}
	return map[string]any{"policy": s.disk.Policy, "usage": s.last, "level": storageLevel(s.last, s.disk.Policy), "checked_at": s.checked, "measurement_error": s.checkError, "candidates": candidates, "eligible_bytes": eligible + outputBytes, "eligible_outputs": outputs, "active_workspaces": len(s.active), "history": s.disk.History, "errors": errors,
		"protected": "미해결 장애·근거·실패 출력·KB·승인·감사 기록·사용자·SSH 설정·백업·컨테이너 볼륨은 보존됩니다. 완료 표시가 없는 임시 작업도 보존합니다."}
}
func (s *storageService) recordLocked(r storageRecord) error {
	// Write a small durable audit before updating the bounded display history.
	f, err := os.OpenFile(s.path+".audit.jsonl", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(f).Encode(r)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	s.disk.History = append([]storageRecord{r}, s.disk.History...)
	if len(s.disk.History) > 200 {
		s.disk.History = s.disk.History[:200]
	}
	return s.saveLocked()
}
func (s *storageService) clean(actor string, automatic bool) (storageRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	r := storageRecord{At: time.Now().UTC(), Host: "앱 서버", Actor: actor, State: "completed", Before: s.last}
	if s.checkError != "" {
		return r, errors.New(s.checkError)
	}
	level := storageLevel(s.last, s.disk.Policy)
	if automatic && (!s.disk.Policy.Enabled || level != "cleanup" && level != "critical") {
		return r, nil
	}
	candidates, err := s.candidatesLocked()
	if err != nil {
		return r, err
	}
	// Persist intent first. If audit cannot be written, do not delete anything.
	intent := r
	intent.State = "started"
	intent.Message = "허용된 완료 작업과 만료된 성공 출력 정리 시작"
	if err := s.recordLocked(intent); err != nil {
		return r, err
	}
	for _, c := range candidates {
		path := filepath.Join(s.root, c.Name)
		if s.active[path] || safeWorkspace(s.root, path) != nil {
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			r.Errors = append(r.Errors, err.Error())
		} else {
			r.Files++
		}
	}
	if s.disk.Policy.ExpireOutputs {
		count, _, err := s.store.RetainRunOutput(time.Now().AddDate(0, 0, -s.disk.Policy.OutputDays), true)
		if err != nil {
			r.Errors = append(r.Errors, err.Error())
		}
		r.Outputs = count
	}
	s.refreshLocked()
	r.After = s.last
	if s.checkError != "" {
		r.Errors = append(r.Errors, s.checkError)
	} else if r.After.Free > r.Before.Free {
		r.Freed = int64(r.After.Free - r.Before.Free)
	}
	if len(r.Errors) > 0 {
		r.State = "partial"
	}
	r.Message = fmt.Sprintf("앱 서버 정리 · 완료 임시 작업 %d개 · 만료 성공 출력 %d건 · 실제 여유 공간 증가 %d바이트", r.Files, r.Outputs, r.Freed)
	if storageLevel(r.After, s.disk.Policy) == "critical" {
		r.Message += " · 공간 부족 지속: 신규 실행 보류 · 원인 분석 필요"
	}
	return r, s.recordLocked(r)
}
func (s *storageService) register(mux *http.ServeMux, root string) {
	admin := func(w http.ResponseWriter, r *http.Request) bool {
		if root != "" && subtle.ConstantTimeCompare([]byte(root), []byte(r.Header.Get("X-Incident-Token"))) == 1 {
			return true
		}
		http.Error(w, "administrator required", 403)
		return false
	}
	mux.HandleFunc("GET /api/settings/storage", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		respond(w, 200, s.status())
	})
	mux.HandleFunc("GET /api/storage/status", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		respond(w, 200, s.status())
	})
	mux.HandleFunc("PUT /api/settings/storage", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		var p storagePolicy
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&p) != nil {
			http.Error(w, "invalid policy", 400)
			return
		}
		if err := s.validate(p); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		s.mu.Lock()
		previous := s.disk.Policy
		s.disk.Policy = p
		err := s.saveLocked()
		if err != nil {
			s.disk.Policy = previous
		}
		s.mu.Unlock()
		if err != nil {
			http.Error(w, "정책 저장 실패", 500)
			return
		}
		respond(w, 200, s.status())
	})
	mux.HandleFunc("POST /api/settings/storage/clean", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		actor := "administrator"
		if p, ok := r.Context().Value(principalKey{}).(issuedToken); ok {
			actor = p.Label + " (" + p.ID + ")"
		}
		result, err := s.clean(actor, false)
		if err != nil {
			http.Error(w, "정리 실패: "+err.Error(), 500)
			return
		}
		respond(w, 200, result)
	})
	mux.HandleFunc("POST /api/settings/storage/nodes/check", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		if !s.cleanNodes(ctx) {
			http.Error(w, "노드 정리 점검이 이미 진행 중입니다", 409)
			return
		}
		respond(w, 200, s.status())
	})
}
func (s *storageService) start(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			if _, err := s.clean("오토파일럿 · 저장 공간 관리", true); err != nil {
				log.Printf("storage cleanup: %v", err)
			}
			s.cleanNodes(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}
