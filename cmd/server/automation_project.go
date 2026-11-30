package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"path"

	"kiki-incident-ai/internal/codegen"
)

func downloadAutomationProject(w http.ResponseWriter, r *http.Request, v automationCodeDraft) {
	if err := codegen.CheckProjectFiles(v.Files); err != nil {
		http.Error(w, "프로젝트 파일 경로를 확인할 수 없습니다", 409)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Project-SHA256", v.Report.SHA256)
	format := r.URL.Query().Get("format")
	if format == "bundle" {
		// Buffer before headers: never publish an apparently successful partial archive.
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		add := func(name, body string) error {
			h := &zip.FileHeader{Name: name, Method: zip.Deflate}
			h.SetMode(0600)
			out, err := z.CreateHeader(h)
			if err != nil {
				return err
			}
			_, err = out.Write([]byte(body))
			return err
		}
		for _, f := range v.Files {
			if err := add(f.Path, f.Content); err != nil {
				http.Error(w, "ZIP 생성 실패", 500)
				return
			}
		}
		report, _ := json.MarshalIndent(v.Report, "", "  ")
		manifestFiles := []map[string]string{}
		for _, f := range v.Files {
			manifestFiles = append(manifestFiles, map[string]string{"path": f.Path, "sha256": codegen.Digest(f.Content)})
		}
		meta, _ := json.MarshalIndent(map[string]any{"id": v.ID, "engine": v.Engine, "mode": "project", "model": v.Model, "revision": v.Revision, "sha256": v.Report.SHA256, "files": manifestFiles}, "", "  ")
		for _, f := range []struct{ name, body string }{{"kiki-validation.json", string(report)}, {"kiki-manifest.json", string(meta)}, {"KIKI-검토안내.md", fmt.Sprintf("# 자동화 프로젝트 초안\n\n실행되지 않은 검토용 프로젝트입니다.\n\n%s\n\n정적 구문·참조 검사만 수행했습니다. 외부 의존성·동적 표현·실행 환경·권한·보안·실제 적용 결과는 별도 검증이 필요합니다.\n\n프로젝트 SHA-256: %s\n", v.Notes, v.Report.SHA256)}} {
			if err := add(f.name, f.body); err != nil {
				http.Error(w, "ZIP 보고서 생성 실패", 500)
				return
			}
		}
		if err := z.Close(); err != nil {
			http.Error(w, "ZIP 생성 실패", 500)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", `attachment; filename="automation-project.zip"`)
		_, _ = w.Write(buf.Bytes())
		return
	}
	if format != "" {
		http.Error(w, "지원하지 않는 다운로드 형식", 400)
		return
	}
	for _, f := range v.Files {
		if f.Path == r.URL.Query().Get("file") {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="`+path.Base(f.Path)+`"`)
			w.Header().Set("X-Code-SHA256", codegen.Digest(f.Content))
			_, _ = w.Write([]byte(f.Content))
			return
		}
	}
	http.Error(w, "다운로드할 프로젝트 파일을 선택하세요", 404)
}
