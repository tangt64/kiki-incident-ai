package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"

	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/service"
)

//go:embed nfs_observe.py
var nfsReadSource string

//go:embed nfs_mount_safety.py
var nfsMountSafetyScript string

var nfsReadScript = nfsMountSafetyScript + "\n" + nfsReadSource

func (s *serviceObserver) readNFS(ctx context.Context, p core.ServiceProfile, address string, cred sshCredential) (service.NFSSnapshot, error) {
	if p.NFS == nil {
		return service.NFSSnapshot{}, errors.New("explicit NFS policy required")
	}
	request := struct {
		Kind          string              `json:"kind"`
		Path          string              `json:"path"`
		NFS           *core.NFSProfile    `json:"nfs"`
		ExpectedState string              `json:"expected_state"`
		Checks        []core.ServiceCheck `json:"checks"`
	}{p.Resource.Kind, p.Resource.Name, p.NFS, p.ExpectedState, p.Checks}
	data, _ := json.Marshal(request)
	command := nfsPythonCommand(nfsReadScript, data)
	expectedUser := cred.User
	if p.NFS.ReadAsRoot {
		expectedUser = "root"
		if cred.User != "root" {
			command = "sudo -n -H -u root -- " + command
		}
	}
	remote := s.remote
	if remote == nil {
		remote = runLiveDemoRemote
	}
	output, err := remote(ctx, address, cred, command)
	if err != nil || len(output) > 64*1024 {
		return service.NFSSnapshot{}, errors.New("NFS SSH collection failed")
	}
	var snapshot service.NFSSnapshot
	if json.Unmarshal(output, &snapshot) != nil || snapshot.Error != "" || snapshot.Actor != expectedUser || snapshot.ActorUID < 0 || expectedUser == "root" && snapshot.ActorUID != 0 || expectedUser != "root" && snapshot.ActorUID == 0 {
		return service.NFSSnapshot{}, errors.New("NFS collector response or execution identity could not be verified")
	}
	return snapshot, nil
}
