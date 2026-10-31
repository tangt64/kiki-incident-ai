package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/service"
)

//go:embed rabbitmq_runtime.py
var rabbitMQScript string

func rabbitMQPlan(p core.ServiceProfile, operation string, extra map[string]any) string {
	request := map[string]any{"operation": operation, "profile": map[string]any{"resource": p.Resource, "rabbitmq": p.RabbitMQ}}
	for k, v := range extra {
		request[k] = v
	}
	data, _ := json.Marshal(request)
	return nfsPythonCommand(rabbitMQScript, data)
}

func (s *serviceObserver) readRabbitMQ(ctx context.Context, p core.ServiceProfile, address string, cred sshCredential) (service.RabbitMQSnapshot, error) {
	if p.RabbitMQ == nil || cred.User != "root" && !p.RabbitMQ.UseSudo {
		return service.RabbitMQSnapshot{}, errors.New("explicit RabbitMQ root execution policy required")
	}
	command := rabbitMQPlan(p, "inspect", nil)
	if cred.User != "root" {
		command = "sudo -n -H -u root -- " + command
	}
	remote := s.remote
	if remote == nil {
		remote = runLiveDemoRemote
	}
	output, err := remote(ctx, address, cred, command)
	var snapshot service.RabbitMQSnapshot
	if err != nil || len(output) > 64*1024 || json.Unmarshal(output, &snapshot) != nil {
		return snapshot, errors.New("RabbitMQ SSH evidence unavailable")
	}
	return snapshot, nil
}
