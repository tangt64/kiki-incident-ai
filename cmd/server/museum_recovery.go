package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"kiki-incident-ai/internal/core"
)

type museumServiceObservation struct {
	At               time.Time `json:"at"`
	IncidentLastSeen time.Time `json:"incident_last_seen,omitempty"`
	State            string    `json:"state"`
	Invocation       string    `json:"invocation_id,omitempty"`
}

func museumSSHTrust(knownHosts string) []string {
	return []string{"-F", "/dev/null", "-o", "StrictHostKeyChecking=yes",
		"-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile=" + knownHosts,
		"-o", "IdentityAgent=none"}
}

func museumShellSSHArgs(port int, knownHosts, key string, password bool) []string {
	args := append([]string{"-T", "-p", strconv.Itoa(port), "-o", "ConnectTimeout=10"}, museumSSHTrust(knownHosts)...)
	if key != "" {
		return append(args, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i", key)
	}
	if password {
		return append(args, "-o", "BatchMode=no", "-o", "NumberOfPasswordPrompts=1")
	}
	return append(args, "-o", "BatchMode=yes")
}

func (s *museumService) museumTaskReader(job museumJob) taskRead {
	return func(ctx context.Context, _ core.GeneratedTask, args ...string) ([]byte, error) {
		if len(job.Snapshot.Targets) != 1 {
			return nil, errors.New("고정된 단일 SSH 대상이 필요합니다")
		}
		target := job.Snapshot.Targets[0]
		credential := s.creds(target.Host)
		if target.User != credential.User || target.Port != credential.port() || credential.User == "" ||
			(credential.IdentityFile == "" && credential.Password == "") {
			return nil, errors.New("Museum이 승인한 SSH 계정·포트·키 또는 비밀번호가 필요합니다")
		}
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		if s.observeRemote != nil {
			return s.observeRemote(ctx, target, credential, s.knownHosts, args...)
		}
		password := credential.IdentityFile == "" && credential.Password != ""
		options := museumShellSSHArgs(target.Port, s.knownHosts, credential.IdentityFile, password)
		name := "ssh"
		if password {
			name = "sshpass"
			options = append([]string{"-e", "ssh"}, options...)
		}
		options = append(options, "--", target.User+"@"+target.Address)
		sudoPassword := credential.SudoPassword != "" && len(args) > 1 && args[0] == "sudo" && args[1] == "-n"
		cmd := exec.CommandContext(ctx, name, append(options, sudoRemoteArgs(credential, args)...)...)
		if password {
			cmd.Env = append(os.Environ(), "SSHPASS="+credential.Password)
		}
		if sudoPassword {
			cmd.Stdin = sudoCommandInput(credential, nil)
		}
		return cmd.CombinedOutput()
	}
}

func (s *museumService) readMuseumService(ctx context.Context, job museumJob) (museumServiceObservation, error) {
	if !inspectUnitPattern.MatchString(job.IncidentUnit) || job.IncidentUnit != job.Snapshot.Template.RecoveryUnit {
		return museumServiceObservation{}, errors.New("검토한 서비스 단위가 필요합니다")
	}
	out, err := s.museumTaskReader(job)(ctx, core.GeneratedTask{},
		"systemctl", "show", "--property=Id,LoadState,ActiveState,InvocationID", "--no-pager", "--", job.IncidentUnit)
	if err != nil {
		return museumServiceObservation{}, fmt.Errorf("Museum SSH 서비스 조회: %w · %s", err, limitOutput(out, nil))
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if name, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			fields[name] = value
		}
	}
	if fields["Id"] != job.IncidentUnit || fields["LoadState"] != "loaded" || fields["ActiveState"] == "" {
		return museumServiceObservation{}, errors.New("승인한 systemd 서비스의 상태를 확인하지 못했습니다")
	}
	return museumServiceObservation{At: time.Now().UTC(), State: fields["ActiveState"], Invocation: fields["InvocationID"]}, nil
}

func (s *museumService) prepareMuseumRecovery(ctx context.Context, job *museumJob) error {
	incident, err := s.museumIncident(job.IncidentID, job.IncidentUnit, job.Snapshot)
	if err != nil {
		return err
	}
	before, err := s.readMuseumService(ctx, *job)
	if err != nil {
		return err
	}
	if before.State != "failed" && before.State != "inactive" {
		return errors.New("실행 전에 대상 서비스 장애 상태를 확인하지 못해 작업을 보류했습니다")
	}
	before.IncidentLastSeen = incident.LastSeen
	err = s.edit(func(d *museumData) error {
		current := museumFindJob(d, job.ID)
		snapshot, err := s.snapshot(*d, job.TemplateID)
		if err != nil || current == nil || current.Status != "executing" || snapshot.Fingerprint != job.Fingerprint {
			return errors.New("실행 전 SSH 설정 또는 작업 대상이 변경됐습니다")
		}
		latest, err := s.museumIncident(job.IncidentID, job.IncidentUnit, snapshot)
		if err != nil || !latest.LastSeen.Equal(before.IncidentLastSeen) {
			return errors.New("실행 전 Incident 근거가 변경됐습니다. 최신 상태를 확인하세요.")
		}
		current.RecoveryBefore = &before
		return nil
	})
	if err == nil {
		job.RecoveryBefore = &before
	}
	return err
}

func (job museumJob) provesMuseumRecovery(incident core.Incident, current museumServiceObservation) bool {
	before, after := job.RecoveryBefore, job.RecoveryAfter
	return job.Status == "succeeded" && job.ExitCode == 0 && job.ApprovedBy != "" &&
		before != nil && after != nil && before.At.Before(after.At) && !after.At.After(job.UpdatedAt) &&
		!before.At.Before(incident.LastSeen) && before.IncidentLastSeen.Equal(incident.LastSeen) &&
		(before.State == "failed" || before.State == "inactive") && after.State == "active" && current.State == "active" &&
		museumJobIDPattern.MatchString(after.Invocation) && after.Invocation != strings.Repeat("0", 32) &&
		after.Invocation != before.Invocation && after.Invocation == current.Invocation
}
