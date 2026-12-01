package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"kiki-incident-ai/internal/codegen"
)

func museumActor(r *http.Request) issuedToken {
	v, _ := r.Context().Value(principalKey{}).(issuedToken)
	return v
}
func museumAdmin(w http.ResponseWriter, r *http.Request) bool {
	if museumActor(r).Role != "admin" {
		http.Error(w, "관리자 승인이 필요합니다", 403)
		return false
	}
	return true
}
func museumError(w http.ResponseWriter, e error) { http.Error(w, e.Error(), 409) }
func museumEngine(v string) string {
	if v == "terraform" {
		return "opentofu"
	}
	return v
}
func museumReport(engine, entry string, files []codegen.ProjectFile) codegen.Report {
	if engine == "opentofu" {
		engine = "terraform"
	}
	if engine != "shell" {
		return codegen.ValidateBundle(engine, files, entry)
	}
	r := codegen.Report{Status: "invalid", SHA256: codegen.ProjectDigest(files), Checks: []codegen.Check{}, Files: []codegen.FileReport{}}
	for _, f := range files {
		if f.Path == entry {
			r = codegen.Validate("shell", f.Content)
			r.SHA256 = codegen.ProjectDigest(files)
			return r
		}
	}
	r.Checks = append(r.Checks, codegen.Check{Name: "진입 파일", Status: "failed", Detail: "선택한 스크립트가 없습니다"})
	return r
}
func (s *museumService) importVersion(assetID, name, description, engine, entry, source, actor string, files []codegen.ProjectFile, expected int) (museumAsset, error) {
	engine = museumEngine(engine)
	if strings.TrimSpace(name) == "" || len(name) > 120 || len(description) > 2000 {
		return museumAsset{}, errors.New("자산 이름·설명 길이를 확인하세요")
	}
	if engine != "ansible" && engine != "opentofu" && engine != "shell" {
		return museumAsset{}, errors.New("Ansible·OpenTofu·Shell 중 하나를 선택하세요")
	}
	if e := codegen.CheckFiles(files, 1); e != nil {
		return museumAsset{}, e
	}
	found := false
	for _, f := range files {
		if strings.HasPrefix(path.Base(f.Path), "_museum_") {
			return museumAsset{}, errors.New("_museum_ 접두사는 실행 워커 예약 이름입니다")
		}
		if f.Path == entry {
			found = true
		}
	}
	if !found {
		return museumAsset{}, errors.New("진입 파일이 없습니다")
	}
	if engine == "ansible" && !strings.HasSuffix(entry, ".yml") && !strings.HasSuffix(entry, ".yaml") || engine == "opentofu" && !strings.HasSuffix(entry, ".tf") {
		return museumAsset{}, errors.New("진입 파일 확장자를 확인하세요")
	}
	report := museumReport(engine, entry, files)
	hash := codegen.Digest(engine + "\n" + entry + "\n" + codegen.ProjectDigest(files))
	var result museumAsset
	e := s.edit(func(d *museumData) error {
		index := -1
		for i, a := range d.Assets {
			if a.ID == assetID {
				index = i
			}
		}
		if assetID != "" && index < 0 {
			return errors.New("자산이 없습니다")
		}
		if index < 0 {
			if len(d.Assets) >= 50 {
				return errors.New("Museum 자산 한도 50개입니다")
			}
			d.Assets = append(d.Assets, museumAsset{ID: museumID(), Engine: engine, Versions: []museumVersion{}})
			index = len(d.Assets) - 1
		}
		a := &d.Assets[index]
		if a.Engine != engine {
			return errors.New("기존 자산의 엔진은 변경할 수 없습니다")
		}
		if len(a.Versions) != expected {
			return errors.New("자산 버전이 변경됐습니다. 다시 조회하세요")
		}
		if len(a.Versions) >= 10 {
			return errors.New("자산별 버전은 최대 10개입니다. 새 자산으로 등록하세요")
		}
		a.Name, a.Description = name, description
		a.Versions = append(a.Versions, museumVersion{Number: len(a.Versions) + 1, Entry: entry, Files: files, SHA256: hash, Report: report, CreatedAt: time.Now().UTC(), Actor: actor, Source: source})
		result = *a
		return nil
	})
	return result, e
}
func museumZip(raw []byte) ([]codegen.ProjectFile, error) {
	if len(raw) > 2<<20 {
		return nil, errors.New("ZIP 파일은 2 MiB 이하여야 합니다")
	}
	z, e := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if e != nil {
		return nil, e
	}
	if len(z.File) > 100 {
		return nil, errors.New("ZIP 항목이 너무 많습니다")
	}
	files := []codegen.ProjectFile{}
	total := 0
	seen := map[string]bool{}
	for _, f := range z.File {
		if f.Mode()&os.ModeSymlink != 0 || (!f.Mode().IsRegular() && !f.FileInfo().IsDir()) {
			return nil, errors.New("심볼릭 링크는 가져올 수 없습니다")
		}
		p := strings.TrimSuffix(f.Name, "/")
		if e := codegen.CheckFiles([]codegen.ProjectFile{{Path: p, Content: ""}}, 1); e != nil {
			if f.Name != "kiki-manifest.json" && f.Name != "kiki-validation.json" && f.Name != "KIKI-검토안내.md" {
				return nil, e
			}
		}
		if seen[strings.ToLower(f.Name)] {
			return nil, errors.New("중복 ZIP 항목")
		}
		seen[strings.ToLower(f.Name)] = true
		if f.FileInfo().IsDir() {
			continue
		}
		if f.UncompressedSize64 > 32768 {
			return nil, errors.New("파일당 32 KiB 한도")
		}
		r, e := f.Open()
		if e != nil {
			return nil, e
		}
		b, e := io.ReadAll(io.LimitReader(r, 32769))
		_ = r.Close()
		if e != nil || len(b) > 32768 {
			return nil, errors.New("ZIP 해제 크기 한도")
		}
		total += len(b)
		if total > 256<<10 {
			return nil, errors.New("ZIP 총 해제 크기 한도")
		}
		if f.Name == "kiki-manifest.json" || f.Name == "kiki-validation.json" || f.Name == "KIKI-검토안내.md" || f.Name == "museum-manifest.json" {
			continue
		}
		files = append(files, codegen.ProjectFile{Path: f.Name, Content: string(b)})
	}
	if e := codegen.CheckFiles(files, 1); e != nil {
		return nil, e
	}
	return files, nil
}
func (s *museumService) register(mux *http.ServeMux) {
	const b = "/api/museum"
	mux.HandleFunc("GET "+b, func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		assets := []museumAsset{}
		for _, a := range s.data.Assets {
			copy := a
			copy.Versions = append([]museumVersion{}, a.Versions...)
			for i := range copy.Versions {
				copy.Versions[i].Files = nil
			}
			assets = append(assets, copy)
		}
		jobs := []map[string]any{}
		waiting := s.museumWaits()
		for i := len(s.data.Jobs) - 1; i >= 0; i-- {
			j := s.visibleJobLocked(s.data.Jobs[i])
			jobs = append(jobs, map[string]any{"id": j.ID, "template_id": j.TemplateID, "status": j.Status, "created_at": j.CreatedAt, "fingerprint": j.Fingerprint, "engine": j.Snapshot.Asset.Engine, "waiting_targets": waiting[j.ID]})
		}
		respond(w, 200, map[string]any{"inventories": s.data.Inventories, "assets": assets, "templates": s.data.Templates, "jobs": jobs, "nodes": s.nodes(), "execution_enabled": s.enabled, "runner_image": s.image, "local_test": s.localTest})
	})
	for _, method := range []string{"POST", "PUT"} {
		route := b + "/inventories"
		if method == "PUT" {
			route += "/{id}"
		}
		mux.HandleFunc(method+" "+route, func(w http.ResponseWriter, r *http.Request) {
			if !museumAdmin(w, r) {
				return
			}
			var in museumInventory
			if !automationCodeDecode(w, r, &in) {
				return
			}
			if strings.TrimSpace(in.Name) == "" || len(in.Name) > 120 {
				http.Error(w, "인벤토리 이름을 확인하세요", 400)
				return
			}
			if _, _, e := s.resolveInventory(in); e != nil {
				http.Error(w, e.Error(), 400)
				return
			}
			var result museumInventory
			e := s.edit(func(d *museumData) error {
				if r.Method == "POST" {
					if len(d.Inventories) >= 50 {
						return errors.New("인벤토리 한도")
					}
					in.ID, in.Revision = museumID(), 1
					d.Inventories = append(d.Inventories, in)
					result = in
					return nil
				}
				for i, v := range d.Inventories {
					if v.ID == r.PathValue("id") {
						if in.Revision != v.Revision {
							return errors.New("인벤토리 개정이 변경됐습니다")
						}
						in.ID, in.Revision = v.ID, v.Revision+1
						d.Inventories[i] = in
						result = in
						return nil
					}
				}
				return errors.New("인벤토리가 없습니다")
			})
			if e != nil {
				museumError(w, e)
				return
			}
			respond(w, 200, result)
		})
	}
	mux.HandleFunc("GET "+b+"/inventories/{id}/preview", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, v := range s.data.Inventories {
			if v.ID == r.PathValue("id") {
				targets, export, e := s.resolveInventory(v)
				if e != nil {
					museumError(w, e)
					return
				}
				respond(w, 200, map[string]any{"inventory": v, "targets": targets, "ansible_inventory": export, "credential_values_included": false})
				return
			}
		}
		http.Error(w, "인벤토리가 없습니다", 404)
	})
	mux.HandleFunc("GET "+b+"/inventories/{id}/export", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, v := range s.data.Inventories {
			if v.ID == r.PathValue("id") {
				_, data, e := s.resolveInventory(v)
				if e != nil {
					museumError(w, e)
					return
				}
				w.Header().Set("Content-Disposition", `attachment; filename="inventory.json"`)
				respond(w, 200, data)
				return
			}
		}
		http.Error(w, "인벤토리가 없습니다", 404)
	})
	mux.HandleFunc("POST "+b+"/assets", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Name        string                `json:"name"`
			Description string                `json:"description"`
			Engine      string                `json:"engine"`
			Entry       string                `json:"entry"`
			Files       []codegen.ProjectFile `json:"files"`
			DraftID     string                `json:"draft_id"`
			DraftSHA256 string                `json:"draft_sha256"`
		}
		if !automationCodeDecode(w, r, &in) {
			return
		}
		source := "manual"
		if in.DraftID != "" {
			if len(in.Files) > 0 {
				http.Error(w, "생성 초안과 파일을 혼합하지 마세요", 400)
				return
			}
			s.drafts.mu.Lock()
			var draft *automationCodeDraft
			for _, v := range s.drafts.drafts {
				if v.ID == in.DraftID {
					x := v
					draft = &x
					break
				}
			}
			s.drafts.mu.Unlock()
			if draft == nil {
				http.Error(w, "생성 초안을 찾을 수 없습니다", 404)
				return
			}
			if in.DraftSHA256 != "" && in.DraftSHA256 != draft.Report.SHA256 {
				http.Error(w, "초안의 저장본이 변경됐습니다. 다시 불러오세요", http.StatusConflict)
				return
			}
			in.Engine = draft.Engine
			in.Files = draft.Files
			if len(in.Files) == 0 {
				in.Files = []codegen.ProjectFile{{Path: codegen.Filename(in.Engine), Content: draft.Code}}
			}
			if in.Entry == "" {
				in.Entry = codegen.Filename(in.Engine)
				if draft.Mode == "project" && in.Engine == "ansible" {
					in.Entry = "site.yml"
				}
			}
			source = "codegen:" + draft.ID
		}
		a, e := s.importVersion("", in.Name, in.Description, in.Engine, in.Entry, source, museumActor(r).ID, in.Files, 0)
		if e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
		respond(w, 201, a)
	})
	mux.HandleFunc("POST "+b+"/assets/import", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 3<<20)
		if e := r.ParseMultipartForm(3 << 20); e != nil {
			http.Error(w, "가져오기 요청 크기·형식을 확인하세요", 400)
			return
		}
		defer r.MultipartForm.RemoveAll()
		file, h, e := r.FormFile("file")
		if e != nil {
			http.Error(w, "파일을 선택하세요", 400)
			return
		}
		defer file.Close()
		raw, e := io.ReadAll(io.LimitReader(file, 2<<20+1))
		if e != nil || len(raw) > 2<<20 {
			http.Error(w, "가져오기 파일 크기를 확인하세요", 400)
			return
		}
		files := []codegen.ProjectFile{{Path: h.Filename, Content: string(raw)}}
		if strings.HasSuffix(strings.ToLower(h.Filename), ".zip") {
			files, e = museumZip(raw)
			if e != nil {
				http.Error(w, e.Error(), 400)
				return
			}
		}
		a, e := s.importVersion("", r.FormValue("name"), r.FormValue("description"), r.FormValue("engine"), r.FormValue("entry"), "upload", museumActor(r).ID, files, 0)
		if e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
		respond(w, 201, a)
	})
	mux.HandleFunc("GET "+b+"/assets/{id}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, a := range s.data.Assets {
			if a.ID == r.PathValue("id") {
				respond(w, 200, a)
				return
			}
		}
		http.Error(w, "자산이 없습니다", 404)
	})
	mux.HandleFunc("PUT "+b+"/assets/{id}", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Name            string                `json:"name"`
			Description     string                `json:"description"`
			Engine          string                `json:"engine"`
			Entry           string                `json:"entry"`
			Files           []codegen.ProjectFile `json:"files"`
			ExpectedVersion int                   `json:"expected_version"`
		}
		if !automationCodeDecode(w, r, &in) {
			return
		}
		a, e := s.importVersion(r.PathValue("id"), in.Name, in.Description, in.Engine, in.Entry, "edit", museumActor(r).ID, in.Files, in.ExpectedVersion)
		if e != nil {
			museumError(w, e)
			return
		}
		respond(w, 200, a)
	})
	mux.HandleFunc("POST "+b+"/assets/{id}/publish", func(w http.ResponseWriter, r *http.Request) {
		if !museumAdmin(w, r) {
			return
		}
		var in struct {
			Version int    `json:"version"`
			SHA256  string `json:"sha256"`
		}
		if !automationCodeDecode(w, r, &in) {
			return
		}
		e := s.edit(func(d *museumData) error {
			for i := range d.Assets {
				a := &d.Assets[i]
				if a.ID == r.PathValue("id") {
					for j := range a.Versions {
						v := &a.Versions[j]
						if v.Number == in.Version && v.SHA256 == in.SHA256 {
							if v.Report.Status == "invalid" {
								return errors.New("검사 오류를 수정한 버전만 게시할 수 있습니다")
							}
							v.Published = true
							return nil
						}
					}
				}
			}
			return errors.New("게시할 버전·해시를 확인하세요")
		})
		if e != nil {
			museumError(w, e)
			return
		}
		respond(w, 200, map[string]bool{"published": true})
	})
	mux.HandleFunc("POST "+b+"/assets/{id}/archive", func(w http.ResponseWriter, r *http.Request) {
		if !museumAdmin(w, r) {
			return
		}
		var in struct {
			Archived bool `json:"archived"`
		}
		if !automationCodeDecode(w, r, &in) {
			return
		}
		e := s.edit(func(d *museumData) error {
			for i := range d.Assets {
				if d.Assets[i].ID == r.PathValue("id") {
					d.Assets[i].Archived = in.Archived
					return nil
				}
			}
			return errors.New("자산이 없습니다")
		})
		if e != nil {
			museumError(w, e)
			return
		}
		respond(w, 200, map[string]bool{"archived": in.Archived})
	})
	mux.HandleFunc("GET "+b+"/assets/{id}/download", s.assetDownload)
	for _, method := range []string{"POST", "PUT"} {
		route := b + "/templates"
		if method == "PUT" {
			route += "/{id}"
		}
		mux.HandleFunc(method+" "+route, func(w http.ResponseWriter, r *http.Request) {
			var in museumTemplate
			if !automationCodeDecode(w, r, &in) {
				return
			}
			if strings.TrimSpace(in.Name) == "" || len(in.Name) > 120 || !museumName.MatchString(in.Workspace) {
				http.Error(w, "템플릿 이름·워크스페이스(소문자·숫자·밑줄)를 확인하세요", 400)
				return
			}
			in.RecoveryUnit = strings.TrimSpace(in.RecoveryUnit)
			var result museumTemplate
			e := s.edit(func(d *museumData) error {
				index := -1
				if r.Method == "PUT" {
					for i, t := range d.Templates {
						if t.ID == r.PathValue("id") {
							index = i
						}
					}
					if index < 0 || d.Templates[index].Revision != in.Revision {
						return errors.New("템플릿 개정을 다시 조회하세요")
					}
					in.ID, in.Revision = d.Templates[index].ID, in.Revision+1
					d.Templates[index] = in
				} else {
					if len(d.Templates) >= 100 {
						return errors.New("작업 템플릿 한도")
					}
					in.ID, in.Revision = museumID(), 1
					d.Templates = append(d.Templates, in)
				}
				snapshot, e := s.snapshot(*d, in.ID)
				if e != nil {
					return e
				}
				if snapshot.Asset.Engine == "opentofu" {
					if d.WorkspaceOwners == nil {
						d.WorkspaceOwners = map[string]string{}
					}
					if owner := d.WorkspaceOwners[in.Workspace]; owner != "" && owner != in.ID {
						return errors.New("Workspace에 기존 State 소유권이 있습니다. 다른 이름을 선택하세요")
					}
					d.WorkspaceOwners[in.Workspace] = in.ID

					for _, t := range d.Templates {
						if t.ID != in.ID && t.Workspace == in.Workspace {
							for _, a := range d.Assets {
								if a.ID == t.AssetID && a.Engine == "opentofu" {
									return errors.New("OpenTofu Workspace는 다른 템플릿과 공유할 수 없습니다")
								}
							}
						}
					}
				}
				result = in
				return nil
			})
			if e != nil {
				museumError(w, e)
				return
			}
			respond(w, 200, result)
		})
	}
	mux.HandleFunc("GET "+b+"/templates/{id}/preview", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		v, e := s.snapshot(s.data, r.PathValue("id"))
		if e != nil {
			museumError(w, e)
			return
		}
		respond(w, 200, v)
	})
	s.registerJobs(mux)
}
func (s *museumService) assetDownload(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	var a museumAsset
	for _, x := range s.data.Assets {
		if x.ID == r.PathValue("id") {
			a = x
			break
		}
	}
	s.mu.Unlock()
	var v museumVersion
	version, _ := strconv.Atoi(r.URL.Query().Get("version"))
	for _, x := range a.Versions {
		if x.Number == version {
			v = x
		}
	}
	if v.Number == 0 {
		http.Error(w, "자산 버전이 없습니다", 404)
		return
	}
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, f := range v.Files {
		h := &zip.FileHeader{Name: f.Path, Method: zip.Deflate}
		h.SetMode(0600)
		out, e := z.CreateHeader(h)
		if e != nil {
			http.Error(w, "ZIP 생성 실패", 500)
			return
		}
		_, _ = out.Write([]byte(f.Content))
	}
	m, _ := json.Marshal(map[string]any{"asset_id": a.ID, "name": a.Name, "engine": a.Engine, "version": v.Number, "entry": v.Entry, "sha256": v.SHA256})
	out, _ := z.Create("museum-manifest.json")
	_, _ = out.Write(m)
	_ = z.Close()
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="museum-asset.zip"`)
	_, _ = w.Write(b.Bytes())
}
