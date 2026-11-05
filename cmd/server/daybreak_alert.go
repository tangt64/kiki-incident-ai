package main

import (
	"fmt"
	"strings"
	"time"
)

// Immediate evidence-backed agent notices do not depend on LLM availability.
func daybreakAlert(r securityResult, previous securityResult, existed bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Daybreak 보안 알림 · %s\n검사 시각 %s · 설정 발견 %d건\n", r.Host, r.At.Format(time.RFC3339), len(r.Findings))
	if r.Error != "" {
		fmt.Fprintf(&b, "검사 실패: %s\n현재 노드의 보안·CVE 상태는 미확인입니다. 접속·권한을 확인한 뒤 재검사하세요.", r.Error)
		return b.String()
	}
	if r.CVE == nil {
		b.WriteString("읽기 전용 설정 점검의 변화입니다. 이 기록에 설치 패키지 CVE 근거는 없습니다.")
		return b.String()
	}
	c := r.CVE
	if c.State != "complete" {
		if c.State == "disabled" {
			b.WriteString("설치 패키지 CVE 검사가 꺼져 있습니다. 이전 발견이 해결됐다는 뜻이 아닙니다.")
		} else {
			fmt.Fprintf(&b, "CVE 확인 제한 (%s): %s\n미검사·실패를 정상으로 간주하지 않습니다. 검사기·권한·DB를 확인하고 재검사하세요.\n", c.State, c.Reason)
		}
		if c.State != "unsupported" {
			return b.String()
		}
	}
	fmt.Fprintf(&b, "설치 패키지 %d개 · CVE/패키지 조합 %d건 (CRITICAL %d · HIGH %d · MEDIUM %d)\nDB 기준 %s\n", c.PackageCount, c.Total, c.BySeverity["CRITICAL"], c.BySeverity["HIGH"], c.BySeverity["MEDIUM"], c.DBUpdatedAt)
	if c.Total == 0 {
		if existed && previous.CVE != nil && previous.CVE.Total > 0 {
			b.WriteString("재검사 범위에서 이전 CVE가 미검출되었습니다. 패키지·DB·검사 범위를 비교하고 조치 완료 여부를 확인하세요.\n")
		} else {
			b.WriteString("현재 검사 범위에서 CVE가 미검출되었습니다. 모든 취약점 부재를 보증하지 않습니다.\n")
		}
	}
	for i, v := range c.Vulnerabilities {
		if i >= 3 {
			break
		}
		fixed := v.FixedVersion
		if fixed == "" {
			fixed = "제공 정보 없음"
		}
		fmt.Fprintf(&b, "- %s [%s] %s · 설치 %s → 수정판 %s\n", v.CVE, v.Severity, v.Package, v.InstalledVersion, fixed)
	}
	if c.Truncated {
		b.WriteString("상세 결과는 심각도순 최대 200건으로 제한됩니다. 전체 집계와 구분하세요.\n")
	}
	b.WriteString("보안 검사 → Daybreak에서 근거를 확인하세요. 공급자 수정판·영향 범위와 유지보수 시간을 검토하세요. 자동 업데이트·복구는 실행하지 않았습니다.")
	return b.String()
}
