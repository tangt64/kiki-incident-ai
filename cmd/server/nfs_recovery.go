package main

import (
	"bytes"
	"compress/zlib"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/service"
)

//go:embed nfs_recover.py
var nfsRecoveryScript string

// Keep the SSH argument below Windows' command-line limit as well as Linux's.
func nfsPythonCommand(source string, request []byte) string {
	var buffer bytes.Buffer
	w := zlib.NewWriter(&buffer)
	_, _ = w.Write([]byte(source))
	_ = w.Close()
	script := "import base64,zlib;exec(zlib.decompress(base64.b64decode('" + base64.StdEncoding.EncodeToString(buffer.Bytes()) + "')))"
	return "python3 -c " + quoteServiceArg(script) + " " + quoteServiceArg(base64.StdEncoding.EncodeToString(request))
}

type nfsMountRecoveryProvider struct {
	base   *podmanRecoveryProvider // shared policy, credential and node-work gates
	remote liveDemoRemote
}
type nfsMountRecoverySession struct {
	*podmanRecoverySession
	provider *nfsMountRecoveryProvider
	mountID  string
}

func (p *nfsMountRecoveryProvider) Acquire(ctx context.Context, v core.ServiceRecoveryView) (service.RecoverySession, error) {
	n := v.Profile.NFS
	if v.Profile.Resource.Kind != "nfs-mount" || n == nil || n.MountRecovery == nil {
		return nil, errors.New("only explicit missing-mount recovery is supported")
	}
	_, credential, err := p.base.observer.target(v.Profile)
	if err != nil {
		return nil, err
	}
	if credential.User != "root" && !n.MountRecovery.UseSudo {
		return nil, errors.New("mount requires root SSH or explicit existing sudo authorization")
	}
	session, err := p.base.Acquire(ctx, v)
	if err != nil {
		return nil, err
	}
	return &nfsMountRecoverySession{podmanRecoverySession: session.(*podmanRecoverySession), provider: p}, nil
}

func (s *nfsMountRecoverySession) Execute(ctx context.Context, a core.ServiceRecoveryAttempt, before service.Observation) error {
	if err := s.Check(ctx); err != nil {
		return err
	}
	p := s.view.Profile
	if a.Action != "mount" || a.Resource != p.Resource || a.UID != s.view.Grant.UID || before.RecoveryIdentity() != a.InstanceID || before.ProfileVersion != p.Version || core.RecoveryFailureAction(before) != "mount" {
		return errors.New("NFS execution plan identity mismatch")
	}
	deadline := time.Now().Add(15 * time.Second).Unix()
	if expiry := s.view.Grant.ExpiresAt.Unix(); expiry < deadline {
		deadline = expiry
	}
	command := nfsRecoveryPlan(p, a.InstanceID, before, deadline)
	if s.credential.User != "root" {
		command = "sudo -n -H -u root -- " + command
	}
	remote := s.provider.remote
	if remote == nil {
		remote = runLiveDemoRemote
	}
	commandCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	output, err := remote(commandCtx, a.Address, s.credential, command)
	if err != nil || len(output) > 4096 {
		return errors.New("NFS mount execution failed or outcome is unknown")
	}
	var answer struct {
		Succeeded bool   `json:"command_succeeded"`
		Action    string `json:"action"`
		UID       int    `json:"uid"`
		ScopeID   string `json:"scope_id"`
		Target    string `json:"target"`
		MountID   string `json:"mount_id"`
		Error     string `json:"error"`
	}
	if json.Unmarshal(output, &answer) != nil || !answer.Succeeded || answer.Action != "mount" || answer.UID != 0 || answer.ScopeID != a.InstanceID || answer.Target != p.Resource.Name || answer.MountID == "" || answer.Error != "" {
		return errors.New("NFS mount did not acknowledge the approved target; no success inferred")
	}
	s.mountID = "nfs-mount-" + answer.MountID
	return nil
}

func (s *nfsMountRecoverySession) Recovered(a core.ServiceRecoveryAttempt, before, after service.Observation) bool {
	return after.Error == "" && after.RuntimeVerified && after.RuntimeState == "mounted" && after.State == "normal" && after.FunctionalState == "passed" && after.ConfigurationState == "valid" && after.RecoveryIdentity() == a.InstanceID && strings.HasPrefix(after.InstanceID, "nfs-mount-") && after.InstanceID == s.mountID && after.UID != nil && *after.UID == a.UID && after.Owner == before.Owner && after.Purpose == "verification" && !after.At.Before(a.At) && after.ProfileVersion == a.ProfileVersion && after.Resource == a.Resource && after.Address == a.Address
}

func nfsRecoveryPlan(p core.ServiceProfile, instance string, before core.ServiceObservation, deadline int64) string {
	request := map[string]any{"action": "mount", "scope_id": instance, "target_id": before.NFSMountTargetID, "not_after": deadline,
		"profile": map[string]any{"kind": "nfs-mount", "path": p.Resource.Name, "nfs": p.NFS, "expected_state": "mounted", "checks": p.Checks}}
	data, _ := json.Marshal(request)
	source := "__name__='kiki_nfs_recovery'\n" + nfsReadScript + "\n" + nfsRecoveryScript + "\nmount_recovery_main()\n"
	return nfsPythonCommand(source, data)
}
