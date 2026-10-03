package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"kiki-incident-ai/internal/core"
)

const liveDemoUnit = "kiki-demo-fault-agent.service"

type liveDemoRemote func(context.Context, string, sshCredential, ...string) ([]byte, error)

func runLiveDemoRemote(ctx context.Context, address string, credential sshCredential, args ...string) ([]byte, error) {
	return obsSSHCommand(ctx, observabilityBundle{Address: address, credential: credential}, args...).CombinedOutput()
}

func liveDemoTarget(store *core.Store, credentials *sshCredentialStore, host string) (string, sshCredential, error) {
	if host == "" || strings.HasPrefix(host, "demo-") {
		return "", sshCredential{}, errors.New("등록된 실제 시험 노드를 선택하세요")
	}
	for _, node := range store.Nodes() {
		if node.Host == host && node.Registered && executionAddressPattern.MatchString(node.Address) {
			if credentials == nil {
				return node.Address, sshCredential{}, nil
			}
			return node.Address, credentials.get(host), nil
		}
	}
	return "", sshCredential{}, errors.New("주소가 등록된 시험 노드가 필요합니다")
}

func isLiveDemoTrainingIncident(incident core.Incident) bool {
	if incident.Demo || strings.HasPrefix(incident.Host, "demo-") || incident.Unit != liveDemoUnit {
		return false
	}
	for _, evidence := range incident.Evidence {
		if evidence.Source == "demo-live" {
			return true
		}
	}
	return false
}

func createLiveDemoFault(ctx context.Context, store *core.Store, credentials *sshCredentialStore, host string, remote liveDemoRemote) (core.Incident, error) {
	address, credential, err := liveDemoTarget(store, credentials, host)
	if err != nil {
		return core.Incident{}, err
	}
	for _, incident := range store.List() {
		if incident.Host == host && incident.Unit == liveDemoUnit && incident.Status != "resolved" {
			return core.Incident{}, errors.New("이 노드의 시험 장애가 이미 진행 중입니다")
		}
	}
	if remote == nil {
		remote = runLiveDemoRemote
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if output, err := remote(ctx, address, credential, "sudo", "-n", "true"); err != nil {
		return core.Incident{}, fmt.Errorf("SSH·sudo 확인 실패: %s: %w", strings.TrimSpace(string(output)), err)
	}
	if output, err := remote(ctx, address, credential, "systemctl", "list-units", "--all", "--plain", "--no-legend", liveDemoUnit); err != nil {
		return core.Incident{}, fmt.Errorf("시험 서비스 확인 실패: %s: %w", strings.TrimSpace(string(output)), err)
	} else if strings.Contains(string(output), liveDemoUnit) {
		return core.Incident{}, errors.New("대상 노드에 같은 이름의 systemd 유닛이 이미 있습니다")
	}
	output, err := remote(ctx, address, credential, "sudo", "-n", "systemd-run", "--unit=kiki-demo-fault-agent", "/usr/bin/false")
	if err != nil {
		return core.Incident{}, fmt.Errorf("시험 장애 생성 실패: %s: %w", strings.TrimSpace(string(output)), err)
	}
	failed := false
	for i := 0; i < 10; i++ {
		output, _ = remote(ctx, address, credential, "systemctl", "is-failed", liveDemoUnit)
		if strings.TrimSpace(string(output)) == "failed" {
			failed = true
			break
		}
		select {
		case <-ctx.Done():
			break
		case <-time.After(250 * time.Millisecond):
		}
	}
	if !failed {
		return core.Incident{}, errors.New("시험 서비스의 failed 상태를 확인하지 못했습니다. 대상 노드를 점검하세요")
	}
	entry, _ := json.Marshal(map[string]string{
		"_HOSTNAME": host, "UNIT": liveDemoUnit, "PRIORITY": "3",
		"__REALTIME_TIMESTAMP": time.Now().UTC().Format(time.RFC3339Nano),
		"MESSAGE":              liveDemoUnit + ": failed 상태를 SSH로 확인한 실습 전용 transient 서비스입니다. 실제 운영 서비스는 변경하지 않았습니다.",
	})
	if _, err := store.Ingest(bytes.NewReader(append(entry, '\n')), "demo-live", host, 1); err != nil {
		return core.Incident{}, err
	}
	if _, err := store.Correlate(); err != nil {
		return core.Incident{}, err
	}
	for _, incident := range store.List() {
		if incident.Host == host && incident.Unit == liveDemoUnit && incident.Status != "resolved" && isLiveDemoTrainingIncident(incident) {
			return incident, nil
		}
	}
	return core.Incident{}, errors.New("시험 장애는 생성됐지만 Incident를 찾지 못했습니다")
}

func registerLiveDemoVerification(mux *http.ServeMux, store *core.Store, credentials *sshCredentialStore, root string) {
	mux.HandleFunc("POST /api/incidents/{id}/demo-live/verify", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) != 1 {
			http.Error(w, "administrator token required", http.StatusForbidden)
			return
		}
		incident, ok := store.Get(r.PathValue("id"))
		if !ok {
			http.Error(w, "incident not found", http.StatusNotFound)
			return
		}
		state, err := verifyLiveDemoFault(r.Context(), store, credentials, incident, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		respond(w, 200, map[string]string{"status": "resolved", "state": state, "unit": liveDemoUnit})
	})
}

func verifyLiveDemoFault(ctx context.Context, store *core.Store, credentials *sshCredentialStore, incident core.Incident, remote liveDemoRemote) (string, error) {
	if !isLiveDemoTrainingIncident(incident) || incident.Status != "approved" {
		return "", errors.New("승인된 실제 시험 Incident만 검증할 수 있습니다")
	}
	executed := false
	for _, run := range incident.RunbookRuns {
		if run.Mode == "execute" && run.ExitCode == 0 && strings.HasPrefix(run.Runbook, "generated-") {
			executed = true
		}
	}
	if !executed {
		return "", errors.New("성공한 런북 실행 기록이 필요합니다")
	}
	address, credential, err := liveDemoTarget(store, credentials, incident.Host)
	if err != nil {
		return "", err
	}
	if remote == nil {
		remote = runLiveDemoRemote
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	output, _ := remote(ctx, address, credential, "systemctl", "is-failed", liveDemoUnit)
	state := strings.TrimSpace(string(output))
	if state != "inactive" && state != "unknown" && state != "active" {
		return "", errors.New("원격 상태를 검증하지 못했습니다: " + state)
	}
	if err := store.VerifyLiveDemo(incident.ID, state); err != nil {
		return "", err
	}
	return state, nil
}
