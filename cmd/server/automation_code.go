package main

import (
	"archive/zip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"kiki-incident-ai/internal/codegen"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/investigator"
)

type automationCodeDraft struct {
	AutomationKey string                `json:"automation_key,omitempty"`
	ID            string                `json:"id"`
	Mode          string                `json:"mode,omitempty"`
	Files         []codegen.ProjectFile `json:"files,omitempty"`
	Engine        string                `json:"engine"`
	Prompt        string                `json:"prompt"`
	Environment   string                `json:"environment"`
	IncidentID    string                `json:"incident_id,omitempty"`
	Code          string                `json:"code"`
	Notes         string                `json:"notes"`
	Model         string                `json:"model"`
	Source        string                `json:"source"`
	CreatedBy     string                `json:"created_by"`
	CreatedAt     time.Time             `json:"created_at"`
	UpdatedAt     time.Time             `json:"updated_at"`
	Revision      int                   `json:"revision"`
	Report        codegen.Report        `json:"report"`
}
type automationCodeService struct {
	mu              sync.Mutex
	path            string
	drafts          []automationCodeDraft
	generate        func(context.Context, string, string, string, string) (investigator.AutomationDraft, string, error)
	generateProject func(context.Context, string, string, string, string) (investigator.AutomationProjectDraft, string, error)
	incident        func(string) (core.Incident, bool)
	busy            chan struct{}
}

func openAutomationCode(path string, store *core.Store, llm *llmSettings) (*automationCodeService, error) {
	s := &automationCodeService{path: path, drafts: []automationCodeDraft{}, busy: make(chan struct{}, 1), incident: store.Get}
	b, err := os.ReadFile(path)
	if err == nil {
		if err = json.Unmarshal(b, &s.drafts); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if len(s.drafts) > 50 {
		return nil, errors.New("자동화 초안 보존 한도를 초과했습니다")
	}
	s.generate = func(ctx context.Context, engine, prompt, environment, incident string) (investigator.AutomationDraft, string, error) {
		cfg := llm.get()
		draft, err := (investigator.Client{Endpoint: cfg.URL, Model: cfg.Model, APIKey: llm.key(), Admit: llm.interactiveGate("proposer")}).GenerateAutomation(ctx, engine, prompt, environment, incident)
		return draft, cfg.Model, err
	}
	s.generateProject = func(ctx context.Context, engine, prompt, environment, incident string) (investigator.AutomationProjectDraft, string, error) {
		cfg := llm.get()
		draft, err := (investigator.Client{Endpoint: cfg.URL, Model: cfg.Model, APIKey: llm.key(), Admit: llm.interactiveGate("proposer")}).GenerateAutomationProject(ctx, engine, prompt, environment, incident)
		return draft, cfg.Model, err
	}
	return s, nil
}
func (s *automationCodeService) save(next []automationCodeDraft) error {
	b, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), ".automation-code-*")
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
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), s.path); err != nil {
		return err
	}
	s.drafts = next
	return nil
}
func (s *automationCodeService) register(mux *http.ServeMux) {
	const base = "/api/automation-code"
	mux.HandleFunc("GET "+base, func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		rows := []automationCodeDraft{}
		for i := len(s.drafts) - 1; i >= 0; i-- {
			v := s.drafts[i]
			v.Code = ""
			v.Files = nil
			rows = append(rows, v)
		}
		respond(w, 200, rows)
	})
	mux.HandleFunc("POST "+base, func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Engine      string `json:"engine"`
			Mode        string `json:"mode"`
			Prompt      string `json:"prompt"`
			Environment string `json:"environment"`
			IncidentID  string `json:"incident_id"`
		}
		if !automationCodeDecode(w, r, &in) {
			return
		}
		in.Prompt = strings.TrimSpace(in.Prompt)
		in.Environment = strings.TrimSpace(in.Environment)
		in.IncidentID = strings.TrimSpace(in.IncidentID)
		if !codegen.ValidEngine(in.Engine) || len(in.Prompt) < 2 || len(in.Prompt) > 6000 || len(in.Environment) > 2000 || len(in.IncidentID) > 100 {
			http.Error(w, "형식·요청 길이를 확인하세요", 400)
			return
		}
		if in.Mode != "" && in.Mode != "single" && in.Mode != "project" || in.Mode == "project" && in.Engine == "shell" {
			http.Error(w, "프로젝트는 Ansible·Terraform만 지원합니다", 400)
			return
		}
		incident := ""
		if in.IncidentID != "" {
			v, ok := s.incident(in.IncidentID)
			if !ok {
				http.Error(w, "선택한 Incident를 찾을 수 없습니다", 404)
				return
			}
			b, _ := json.Marshal(map[string]string{"id": v.ID, "host": v.Host, "unit": v.Unit, "status": v.Status})
			incident = string(b)
		}
		select {
		case s.busy <- struct{}{}:
			defer func() { <-s.busy }()
		default:
			http.Error(w, "다른 코드 생성 요청이 진행 중입니다. 잠시 후 다시 시도하세요", 429)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 185*time.Second)
		defer cancel()
		var draft investigator.AutomationDraft
		var files []codegen.ProjectFile
		var model string
		var err error
		if in.Mode == "project" {
			var project investigator.AutomationProjectDraft
			project, model, err = s.generateProject(ctx, in.Engine, in.Prompt, in.Environment, incident)
			files = project.Files
			draft.Notes = project.Notes
			if err == nil {
				err = codegen.CheckProjectFiles(files)
			}
		} else {
			draft, model, err = s.generate(ctx, in.Engine, in.Prompt, in.Environment, incident)
		}
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		if len(draft.Notes) > 8000 || in.Mode != "project" && (len(draft.Code) > codegen.MaxCode || strings.TrimSpace(draft.Code) == "") {
			http.Error(w, "생성 코드 크기가 올바르지 않습니다", 502)
			return
		}
		var id [16]byte
		if _, err = rand.Read(id[:]); err != nil {
			http.Error(w, "초안 ID 생성 실패", 500)
			return
		}
		now := time.Now().UTC()
		actor, _ := r.Context().Value(principalKey{}).(issuedToken)
		v := automationCodeDraft{ID: hex.EncodeToString(id[:]), Engine: in.Engine, Prompt: in.Prompt, Environment: in.Environment, IncidentID: in.IncidentID, Code: draft.Code, Notes: draft.Notes, Model: model, Source: "local_llm", CreatedBy: actor.ID, CreatedAt: now, UpdatedAt: now, Revision: 1, Report: codegen.Validate(in.Engine, draft.Code)}
		if in.Mode == "project" {
			v.Mode = "project"
			v.Files = files
			v.Report = codegen.ValidateProject(in.Engine, files)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		next := append(append([]automationCodeDraft{}, s.drafts...), v)
		if len(next) > 50 {
			next = next[len(next)-50:]
		}
		if err = s.save(next); err != nil {
			http.Error(w, "초안 저장 실패", 500)
			return
		}
		respond(w, 201, v)
	})
	mux.HandleFunc("GET "+base+"/{id}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, v := range s.drafts {
			if v.ID == r.PathValue("id") {
				respond(w, 200, v)
				return
			}
		}
		http.Error(w, "초안을 찾을 수 없습니다", 404)
	})
	mux.HandleFunc("POST "+base+"/{id}/validate", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Code   string                `json:"code"`
			Files  []codegen.ProjectFile `json:"files"`
			SHA256 string                `json:"sha256"`
		}
		if !automationCodeDecode(w, r, &in) {
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for i, v := range s.drafts {
			if v.ID != r.PathValue("id") {
				continue
			}
			if in.SHA256 != v.Report.SHA256 {
				http.Error(w, "초안이 변경됐습니다. 다시 조회하세요", 409)
				return
			}
			if v.Mode == "project" {
				if in.Code != "" {
					http.Error(w, "프로젝트는 files 배열로 편집합니다", 400)
					return
				}
				if err := codegen.CheckProjectFiles(in.Files); err != nil {
					http.Error(w, err.Error(), 400)
					return
				}
				changed := codegen.ProjectDigest(in.Files) != v.Report.SHA256
				v.Files = in.Files
				v.Report = codegen.ValidateProject(v.Engine, v.Files)
				if changed {
					v.Revision++
					v.Source = "local_llm_edited"
				}
			} else {
				if len(in.Files) > 0 || len(in.Code) > codegen.MaxCode || strings.TrimSpace(in.Code) == "" {
					http.Error(w, "코드 길이·편집 형식을 확인하세요", 400)
					return
				}
				v.Report = codegen.Validate(v.Engine, in.Code)
				if in.Code != v.Code {
					v.Revision++
					v.Source = "local_llm_edited"
				}
				v.Code = in.Code
			}
			v.UpdatedAt = time.Now().UTC()
			next := append([]automationCodeDraft{}, s.drafts...)
			next[i] = v
			if err := s.save(next); err != nil {
				http.Error(w, "검사 결과 저장 실패", 500)
				return
			}
			respond(w, 200, v)
			return
		}
		http.Error(w, "초안을 찾을 수 없습니다", 404)
	})
	mux.HandleFunc("GET "+base+"/{id}/download", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		var selected *automationCodeDraft
		for _, v := range s.drafts {
			if v.ID == r.PathValue("id") {
				copy := v
				selected = &copy
				break
			}
		}
		s.mu.Unlock()
		if selected == nil {
			http.Error(w, "초안을 찾을 수 없습니다", 404)
			return
		}
		v := *selected
		if r.URL.Query().Get("sha256") != v.Report.SHA256 {
			http.Error(w, "다운로드 대상이 변경됐습니다. 다시 조회하세요", 409)
			return
		}
		if v.Mode == "project" {
			downloadAutomationProject(w, r, v)
			return
		}
		format := r.URL.Query().Get("format")
		if format != "" && format != "bundle" {
			http.Error(w, "지원하지 않는 다운로드 형식", 400)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Code-SHA256", v.Report.SHA256)
		if format == "bundle" {
			w.Header().Set("Content-Type", "application/zip")
			w.Header().Set("Content-Disposition", `attachment; filename="automation-draft.zip"`)
			z := zip.NewWriter(w)
			defer z.Close()
			report, _ := json.MarshalIndent(v.Report, "", "  ")
			meta, _ := json.MarshalIndent(map[string]any{"id": v.ID, "engine": v.Engine, "model": v.Model, "source": v.Source, "revision": v.Revision, "incident_id": v.IncidentID, "sha256": v.Report.SHA256, "created_at": v.CreatedAt}, "", "  ")
			for _, f := range []struct{ name, body string }{{codegen.Filename(v.Engine), v.Code}, {"validation.json", string(report)}, {"manifest.json", string(meta)}, {"README.md", fmt.Sprintf("# 자동화 코드 초안\n\n실행되지 않은 검토용 초안입니다.\n\n%s\n\n구문 통과는 실환경 검증·보안 승인·실행 성공을 의미하지 않습니다. 자격 증명은 별도로 주입하고 대상과 변경 범위를 검토하세요.\n\nSHA-256: %s\n", v.Notes, v.Report.SHA256)}} {
				h := &zip.FileHeader{Name: f.name, Method: zip.Deflate}
				h.SetMode(0600)
				if out, err := z.CreateHeader(h); err == nil {
					_, _ = out.Write([]byte(f.body))
				}
			}
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+codegen.Filename(v.Engine)+`"`)
		_, _ = w.Write([]byte(v.Code))
	})
}
func automationCodeDecode(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		http.Error(w, "요청 JSON 형식 또는 크기를 확인하세요", 400)
		return false
	}
	var more any
	if err := d.Decode(&more); err != io.EOF {
		http.Error(w, "하나의 JSON 요청만 허용합니다", 400)
		return false
	}
	return true
}
