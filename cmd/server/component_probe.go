package main

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"kiki-incident-ai/internal/core"
	"net/http"
	"strings"
	"time"
)

//go:embed component_probe.py
var componentProbe string

func componentReport(output []byte) (map[string][]string, bool) {
	var data map[string][]string
	sizes := map[string]int{"prometheus": 2, "node-exporter": 2, "alloy": 2, "loki": 2, "gatewayd": 2, "auditd": 1, "journald": 1, "trivy": 1, "oscap": 1}
	if json.Unmarshal(output, &data) != nil || len(data) != len(sizes) {
		return nil, false
	}
	for key, n := range sizes {
		if len(data[key]) != n {
			return nil, false
		}
		for _, v := range data[key] {
			switch v {
			case "ready", "failed", "unknown", "missing", "running", "stopped", "available":
			default:
				return nil, false
			}
		}
	}
	return data, true
}

func registerComponentProbe(mux *http.ServeMux, store *core.Store, credentials *sshCredentialStore, root string) {
	mux.HandleFunc("POST /api/nodes/{host}/components", func(w http.ResponseWriter, r *http.Request) {
		if root == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) != 1 {
			http.Error(w, "관리자 권한이 필요합니다", 403)
			return
		}
		host := r.PathValue("host")
		address, cred, err := liveDemoTarget(store, credentials, host)
		if err != nil || cred.User == "" {
			http.Error(w, "등록된 노드와 SSH 설정을 확인하세요", 400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 32*time.Second)
		defer cancel()
		out, err := testSSHConnection(ctx, address, cred, "sudo", "-n", "/usr/bin/python3", "-I", "-c", quoteServiceArg(componentProbe))
		if err != nil {
			http.Error(w, "점검 실패 · SSH, sudo 권한 및 Python 3 실행 환경을 확인하세요. 설치 여부는 미확인입니다.", 502)
			return
		}
		data, ok := componentReport(out)
		if !ok {
			http.Error(w, "점검 응답 형식을 확인할 수 없습니다", 502)
			return
		}
		current, _, err := liveDemoTarget(store, credentials, host)
		if err != nil || current != address {
			http.Error(w, "대상 주소가 변경되어 다시 점검해야 합니다", 409)
			return
		}
		now := time.Now().UTC()
		evidence := map[string]time.Time{}
		for _, e := range store.RecentNodeEvidence(host, 100) {
			if (strings.HasPrefix(e.Source, "gatewayd:") || strings.Contains(e.Source, "journal")) && e.Time.After(evidence["journal"]) && !e.Time.After(now) {
				evidence["journal"] = e.Time
			}
		}
		for _, c := range store.Inspections(host, 1) {
			if len(c.Metrics) > 0 && !c.At.After(now) {
				evidence["metrics"] = c.At
			}
		}
		respond(w, 200, map[string]any{"at": now, "components": data, "evidence": evidence})
	})
}
