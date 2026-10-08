package main

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

type securityWorkflow struct {
	Severity  string     `json:"severity"`
	Host      string     `json:"host"`
	Code      string     `json:"code"`
	Address   string     `json:"address"`
	Title     string     `json:"title"`
	Status    string     `json:"status"`
	Reason    string     `json:"reason,omitempty"`
	Actor     string     `json:"actor,omitempty"`
	UpdatedAt time.Time  `json:"updated_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

func (d *daybreakService) reconcileFindingsLocked(r securityResult) {
	if d.disk.Workflow == nil {
		d.disk.Workflow = map[string]securityWorkflow{}
	}
	present := map[string]bool{}
	for _, f := range r.Findings {
		key := r.Host + "|" + f.Code
		present[key] = true
		v, ok := d.disk.Workflow[key]
		if !ok || v.Address != r.Address || v.Status == "resolved" {
			v = securityWorkflow{Host: r.Host, Address: r.Address, Code: f.Code, Title: f.Title, Severity: f.Severity, Status: "unaddressed", UpdatedAt: r.At}
		}
		if v.Status == "exception" && v.ExpiresAt != nil && !r.At.Before(*v.ExpiresAt) {
			v.Status = "unaddressed"
			v.Reason = "예외 기간 만료"
			v.UpdatedAt = r.At
		}
		v.Severity = f.Severity
		d.disk.Workflow[key] = v
	}
	for key, v := range d.disk.Workflow {
		if v.Host != r.Host || v.Address != r.Address {
			continue
		}
		if v.Status == "exception" && v.ExpiresAt != nil && !r.At.Before(*v.ExpiresAt) {
			v.Status = "unaddressed"
			v.Reason = "예외 기간 만료"
			v.UpdatedAt = r.At
		}
		if !present[key] && securityFindingChecked(v.Code, r) && v.Status == "recheck" && r.At.After(v.UpdatedAt) {
			v.Status = "resolved"
			v.UpdatedAt = r.At
			v.Reason = "해당 항목 재검사 성공 · 발견 사항 미검출"
		}
		d.disk.Workflow[key] = v
	}
}
func securityFindingChecked(code string, r securityResult) bool {
	if r.Error != "" {
		return false
	}
	name := ""
	switch {
	case strings.HasPrefix(code, "ssh-"):
		name = "SSH 유효 설정"
	case code == "extra-root":
		name = "관리자 계정"
	case code == "sudo-all":
		name = "sudo 권한"
	case code == "sensitive-listener":
		name = "리스닝 포트"
	case code == "firewall":
		name = "방화벽"
	case code == "firewall-empty":
		name = "nftables 규칙"
	case strings.HasPrefix(code, "permissions-"):
		name = "설정 파일 권한"
	case code == "security-updates":
		name = "보안 업데이트 캐시"
	case strings.HasPrefix(code, "privileged-") || strings.HasPrefix(code, "host-write-"):
		name = "컨테이너 목록"
	default:
		return false
	}
	found := false
	for _, c := range r.Checks {
		if c.Name == name {
			if c.State != "checked" {
				return false
			}
			found = true
		}
		if strings.HasPrefix(code, "permissions-") && strings.HasPrefix(c.Name, "/etc/") && c.State != "checked" {
			return false
		}
		if name == "컨테이너 목록" && strings.HasPrefix(c.Name, "컨테이너 권한") && c.State != "checked" {
			return false
		}
	}
	return found
}
func (d *daybreakService) registerWorkflow(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/daybreak/workflow", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		items := []securityWorkflow{}
		now := time.Now().UTC()
		for _, v := range d.disk.Workflow {
			if v.Status == "exception" && v.ExpiresAt != nil && !now.Before(*v.ExpiresAt) {
				v.Status = "unaddressed"
				v.Reason = "예외 기간 만료 · 재검사 필요"
			}
			items = append(items, v)
		}
		sort.Slice(items, func(i, j int) bool {
			return items[i].Host < items[j].Host || items[i].Host == items[j].Host && items[i].Code < items[j].Code
		})
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if offset < 0 {
			offset = 0
		}
		if limit < 1 || limit > 100 {
			limit = 20
		}
		total := len(items)
		if offset > total {
			offset = total
		}
		end := offset + limit
		if end > total {
			end = total
		}
		respond(w, 200, map[string]any{"items": items[offset:end], "total": total, "offset": offset, "limit": limit})
	})
	mux.HandleFunc("PUT /api/daybreak/workflow", func(w http.ResponseWriter, r *http.Request) {
		p := operationsPrincipal(r)
		if p.Role != "admin" {
			http.Error(w, "administrator required", 403)
			return
		}
		var in securityWorkflow
		if !decode(w, r, &in) {
			return
		}
		if in.Status != "unaddressed" && in.Status != "reviewing" && in.Status != "recheck" && in.Status != "exception" {
			http.Error(w, "검사 검증 없이 해결 상태로 변경할 수 없습니다", 400)
			return
		}
		in.Reason = strings.TrimSpace(in.Reason)
		if len([]rune(in.Reason)) > 500 || (in.Status == "exception" && (in.Reason == "" || in.ExpiresAt == nil || !in.ExpiresAt.After(time.Now()) || in.ExpiresAt.After(time.Now().Add(90*24*time.Hour)))) {
			http.Error(w, "예외 사유와 90일 이내 만료 시각이 필요합니다", 400)
			return
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		key := in.Host + "|" + in.Code
		v, ok := d.disk.Workflow[key]
		if !ok {
			http.Error(w, "finding not found", 404)
			return
		}
		old := v
		v.Status = in.Status
		v.Reason = in.Reason
		v.ExpiresAt = in.ExpiresAt
		v.Actor = p.Label
		v.UpdatedAt = time.Now().UTC()
		d.disk.Workflow[key] = v
		if e := d.saveLocked(); e != nil {
			d.disk.Workflow[key] = old
			http.Error(w, "조치 상태 저장 실패", 500)
			return
		}
		respond(w, 200, v)
	})
}
