package main

import (
	"kiki-incident-ai/internal/core"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDaybreakCVEAgentNoticeEvidenceFailureAndRecovery(t *testing.T) {
	store, _ := core.Open(filepath.Join(t.TempDir(), "state.json"))
	d, _ := openDaybreak(filepath.Join(t.TempDir(), "daybreak.json"), store, nil, nil)
	r := securityResult{Host: "notice-node", At: time.Now(), CVE: &daybreakCVEScan{State: "complete", PackageCount: 3, Total: 1, BySeverity: map[string]int{"CRITICAL": 1}, Vulnerabilities: []daybreakCVE{{CVE: "CVE-2026-12345", Severity: "CRITICAL", Package: "openssl", InstalledVersion: "1:3.0-1", FixedVersion: "1:3.0-2"}}}}
	d.record(r)
	messages := store.RecentAgentMessages(100)
	if len(messages) != 1 {
		t.Fatal("missing initial alert")
	}
	text := messages[0].Text
	for _, needle := range []string{"CVE-2026-12345", "CRITICAL", "openssl", "1:3.0-1", "1:3.0-2", "자동 업데이트·복구는 실행하지 않았습니다"} {
		if !strings.Contains(text, needle) {
			t.Fatalf("missing evidence %s", needle)
		}
	}
	if messages[0].Role != "daybreak" || messages[0].Source != "security" || messages[0].AgentName != "Daybreak 보안 에이전트" {
		t.Fatal("major security conversation routing lost")
	}
	d.record(r)
	if len(store.RecentAgentMessages(100)) != 1 {
		t.Fatal("duplicate alert")
	}
	failed := r
	failed.CVE = &daybreakCVEScan{State: "stale", Reason: "DB 만료"}
	d.record(failed)
	messages = store.RecentAgentMessages(100)
	if len(messages) != 2 || !strings.Contains(messages[len(messages)-1].Text, "미검사·실패를 정상으로 간주하지 않습니다") {
		t.Fatal("missing failure alert")
	}
	empty := r
	empty.CVE = &daybreakCVEScan{State: "complete", PackageCount: 3}
	text = daybreakAlert(empty, r, true)
	if !strings.Contains(text, "재검사 범위") || strings.Contains(text, "모두 해결") {
		t.Fatal("unproven remediation claimed")
	}
	if !strings.Contains(daybreakAlert(securityResult{Host: "ssh", Error: "SSH 실패"}, r, true), "미확인") {
		t.Fatal("SSH failure misrepresented")
	}
}
func TestDaybreakCVEAgentNoticeUnfixedAndDisabled(t *testing.T) {
	r := securityResult{Host: "unfixed", CVE: &daybreakCVEScan{State: "complete", Total: 1, Vulnerabilities: []daybreakCVE{{CVE: "CVE-2026-12345", Package: "lib", Severity: "HIGH"}}}}
	if !strings.Contains(daybreakAlert(r, securityResult{}, false), "제공 정보 없음") {
		t.Fatal("unfixed omitted")
	}
	r.CVE = &daybreakCVEScan{State: "disabled"}
	if !strings.Contains(daybreakAlert(r, securityResult{}, false), "이전 발견이 해결됐다는 뜻이 아닙니다") {
		t.Fatal("disabled implies resolved")
	}
}
