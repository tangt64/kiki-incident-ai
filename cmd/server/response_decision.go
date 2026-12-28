package main

import (
	"context"
	"kiki-incident-ai/internal/core"
	"strings"
	"time"
)

func assessServiceResponse(v core.Incident, address string, values map[string]string, err error) core.ResponseDecision {
	d := core.ResponseDecision{Need: "investigate", Runbook: "inspect", Source: "ssh-systemd", Address: address, CheckedAt: time.Now().UTC(), EvidenceCount: len(v.Evidence), Reason: "서비스 상태 확인이 필요합니다. 복구 실행 여부를 아직 확정할 수 없습니다.", NextAction: "읽기 전용 상태·journal 점검 후 재진단"}
	if v.Demo || v.Status == "resolved" {
		d.Need = "unnecessary"
		d.Runbook = "none"
		d.Source = "rules"
		d.Reason = "모의 또는 처리 완료 Incident에 실제 원격 복구는 필요하지 않습니다."
		d.NextAction = "이력·모의 시연 확인"
		return d
	}
	if err != nil {
		d.Reason = "SSH 상태 확인 실패. 연결·권한·수집 경로 확인 후 재진단이 필요합니다."
		return d
	}
	load, active, result := values["LoadState"], values["ActiveState"], values["Result"]
	d.ServiceState = active
	if load != "loaded" {
		d.Reason = "서비스가 로드되지 않았거나 존재를 확인할 수 없습니다. 설치 필요 여부와 서비스명을 먼저 확인하세요."
		return d
	}
	if active == "failed" {
		d.Need = "required"
		d.Runbook = "repair"
		d.Reason = "SSH 점검에서 서비스 failed 상태를 확인했습니다. 원인을 검토한 복구 런북 구성이 필요합니다."
		d.NextAction = "복구안 검토 → 담당자 승인 → 실행 전 점검 → 실행 → 서비스 복구 검증"
		if missingKeyPath(v) != "" {
			d.Reason += " 필수 키 파일 누락 근거가 있으므로 키 배치·경로 수정이 선행되어야 합니다."
		}
		return d
	}
	if (mixedService(v) || incidentSignal(v) == "service-failed" || (runtimeFailureEvidence(v) && incidentSignal(v) == "unknown")) && result == "success" && (active == "active" || (active == "inactive" && values["Type"] == "oneshot")) {
		d.Need = "unnecessary"
		d.Runbook = "none"
		d.Reason = "현재 서비스 상태와 Result=success를 확인했습니다. 이 로그만으로 재시작·복구 스크립트를 실행할 필요는 없습니다."
		d.NextAction = "과거 오류·반복 발생 여부와 서비스 기능 확인. 업무 처리 완료는 별도로 기록하세요."
		return d
	}
	d.Reason = "서비스 상태는 확인했지만 중단·자원·네트워크 문제의 조치 필요 여부는 확정할 수 없습니다. 추가 근거가 필요합니다."
	return d
}

func (s *runbookService) assessResponse(ctx context.Context, v core.Incident) core.ResponseDecision {
	if v.Environment == "validation" || core.IsContainerTask(v) {
		return core.ResponseDecision{Need: "investigate", Runbook: "none", Source: "rules", Reason: restartBarrier(v), NextAction: "작업 권한 및 실행 환경 점검"}
	}
	if core.IsLatency(v) {
		return core.ResponseDecision{Need: "investigate", Runbook: "none", Source: "rules", Reason: restartBarrier(v), NextAction: "지연 분석"}
	}
	if v.Resource != nil {
		if v.Status == "resolved" && v.ResponseDecision != nil {
			return *v.ResponseDecision
		}
		return core.ResponseDecision{Need: "investigate", Runbook: "none", Source: "lifecycle-audit", Reason: "자원 감사와 독립적인 삭제 근거 대기", NextAction: "자원 세대 확인"}
	}
	if core.UserChild(v) != "" {
		return core.ResponseDecision{Need: "investigate", Runbook: "inspect", Source: "rules", Reason: restartBarrier(v), NextAction: "사용자 서비스 로그와 실제 하위 유닛 확인"}
	}
	if v.ClusterProvider != "" {
		return core.ResponseDecision{Need: "investigate", Runbook: "none", Reason: "클러스터 API 읽기 전용 진단", NextAction: "클러스터 진단 근거 확인", Source: "rules"}
	}
	if v.Demo || v.Status == "resolved" {
		return assessServiceResponse(v, "", nil, nil)
	}
	if !inspectUnitPattern.MatchString(v.Unit) {
		if s.extendedEnabled() && containerID(v.Unit) != "" {
			return s.assessContainer(ctx, v)
		}
		d := assessServiceResponse(v, "", nil, nil)
		d.Source = "rules"
		d.Reason = "systemd 외 장애입니다. 확장 검사를 허용하면 CPU·메모리·디스크·네트워크 조사 절차를 생성하고 SSH 검사를 실행할 수 있습니다. 자원 정리·프로세스 종료는 원인 확인 없이 수행하지 않습니다."
		return d
	}
	address, credential, err := liveDemoTarget(s.store, s.credentials, v.Host)
	if err != nil {
		return assessServiceResponse(v, "", nil, err)
	}
	remote := s.taskRemote
	if remote == nil {
		remote = runLiveDemoRemote
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	data, err := remote(ctx, address, credential, "systemctl", "show", v.Unit, "--property=LoadState,ActiveState,Result,Type,ExecMainStatus,ExecMainStartTimestampMonotonic", "--no-pager")
	values := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			values[key] = value
		}
	}
	d := assessServiceResponse(v, address, values, err)
	if d.Need == "unnecessary" && d.ServiceState == "inactive" && (values["ExecMainStatus"] != "0" || values["ExecMainStartTimestampMonotonic"] == "" || values["ExecMainStartTimestampMonotonic"] == "0") {
		d.Need = "investigate"
		d.Reason = "oneshot 실행 및 종료 코드 근거 부족"
		d.NextAction = "실제 실행 기록 확인"
	}
	if err == nil && d.ServiceState == "active" && v.Unit == "sshd.service" && d.Need == "unnecessary" {
		d.Reason = "등록 경로로 SSH 인증 성공 · sshd 활성 확인 · 최초 오류 및 해당 사용자 접속 영향 확인 필요"
	}
	if err == nil && d.ServiceState == "active" && d.Need == "investigate" {
		switch v.Unit {
		case "rsyslog.service":
			d.Reason = "rsyslog 실행 중 · 설정 확인 실패 또는 권한 부족 · 로그 전달 여부 확인 필요"
			if _, e := remote(ctx, address, credential, "sudo", "-n", "rsyslogd", "-N1"); e == nil {
				d.Reason = "rsyslog 설정 검사 통과 · 실제 로그 전달 검증 필요"
			}
		case "podman-restart.service":
			d.Reason = "시작 작업 활성 · 개별 컨테이너의 실행 상태와 헬스 체크 확인 필요"
		}
	}
	if err == nil && d.ServiceState == "failed" && v.Unit == "logrotate.service" {
		b, e := remote(ctx, address, credential, "sudo", "-n", "journalctl", "-u", v.Unit, "-b", "-n", "80", "--no-pager")
		if e != nil || strings.Contains(strings.ToLower(string(b)), "duplicate log entry") {
			d.Need = "investigate"
			d.Runbook = "inspect"
			d.Reason = "로그 순환 직전 오류 조회 실패 · 재시작 보류"
			if e == nil {
				d.Reason = "로그 순환 설정 중복 이력 · 설정 검사 실패 또는 권한 부족 · 재시작 보류"
				check, checkErr := remote(ctx, address, credential, "sudo", "-n", "logrotate", "-d", "/etc/logrotate.conf")
				if strings.Contains(strings.ToLower(string(check)), "duplicate log entry") {
					d.Reason = "설정 검사에서 duplicate log entry 재현 · 중복 정의 대조, 백업, 단일 정의로 수정 후 재검증 필요"
				} else if checkErr == nil {
					d.Reason = "현재 설정 검사 통과 · 과거 중복 오류와 현재 실패 원인 구분 필요"
				}

			}
		}
	}
	return d
}
