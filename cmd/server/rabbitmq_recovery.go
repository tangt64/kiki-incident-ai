package main

import (
	"context"
	"encoding/json"
	"errors"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/service"
	"time"
)

type rabbitMQRecoveryProvider struct {
	base   *podmanRecoveryProvider
	remote liveDemoRemote
}
type rabbitMQRecoverySession struct {
	*podmanRecoverySession
	provider *rabbitMQRecoveryProvider
	attempt  core.ServiceRecoveryAttempt
	before   service.Observation
}

func (p *rabbitMQRecoveryProvider) Acquire(ctx context.Context, v core.ServiceRecoveryView) (service.RecoverySession, error) {
	if v.Profile.Resource.Kind != "rabbitmq-stream" || v.Profile.RabbitMQ == nil {
		return nil, errors.New("explicit stream profile required")
	}
	_, cred, err := p.base.observer.target(v.Profile)
	if err != nil {
		return nil, err
	}
	if cred.User != "root" && !v.Profile.RabbitMQ.UseSudo {
		return nil, errors.New("root SSH or explicit existing sudo required")
	}
	session, err := p.base.Acquire(ctx, v)
	if err != nil {
		return nil, err
	}
	return &rabbitMQRecoverySession{podmanRecoverySession: session.(*podmanRecoverySession), provider: p}, nil
}
func rabbitMQRecoveryRequest(a core.ServiceRecoveryAttempt, before service.Observation, grant string, deadline int64) map[string]any {
	return map[string]any{"action": "add_replica", "scope_id": a.InstanceID, "stream_id": before.RabbitMQ.StreamID, "members": before.RabbitMQ.Members, "grant_id": grant, "attempt_id": a.ID, "not_after": deadline}
}
func (s *rabbitMQRecoverySession) invoke(ctx context.Context, operation string, a core.ServiceRecoveryAttempt, before service.Observation) ([]byte, error) {
	if err := s.Check(ctx); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(40 * time.Second).Unix()
	if expiry := s.view.Grant.ExpiresAt.Unix(); expiry < deadline {
		deadline = expiry
	}
	command := rabbitMQPlan(s.view.Profile, operation, rabbitMQRecoveryRequest(a, before, s.view.Grant.ID, deadline))
	if s.credential.User != "root" {
		command = "sudo -n -H -u root -- " + command
	}
	remote := s.provider.remote
	if remote == nil {
		remote = runLiveDemoRemote
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	output, err := remote(ctx, a.Address, s.credential, command)
	if err != nil || len(output) > 4096 {
		return nil, errors.New("RabbitMQ outcome unknown; new human review required")
	}
	return output, nil
}
func (s *rabbitMQRecoverySession) Execute(ctx context.Context, a core.ServiceRecoveryAttempt, before service.Observation) error {
	p := s.view.Profile
	if a.Action != "add_replica" || a.Resource != p.Resource || a.UID != 0 || before.RecoveryIdentity() != a.InstanceID || !core.ValidRabbitMQIdentity(p, before) || core.RecoveryFailureAction(before) != "add_replica" {
		return errors.New("RabbitMQ approved identity mismatch")
	}
	s.attempt = a
	s.before = before
	output, err := s.invoke(ctx, "recover", a, before)
	if err != nil {
		return err
	}
	var answer struct {
		Succeeded bool   `json:"command_succeeded"`
		Action    string `json:"action"`
		UID       int    `json:"uid"`
		Scope     string `json:"scope_id"`
		Target    string `json:"target_node"`
	}
	if json.Unmarshal(output, &answer) != nil || !answer.Succeeded || answer.Action != "add_replica" || answer.UID != 0 || answer.Scope != a.InstanceID || answer.Target != p.RabbitMQ.TargetNode {
		return errors.New("RabbitMQ replica acknowledgement not verified")
	}
	return nil
}
func (s *rabbitMQRecoverySession) Recovered(a core.ServiceRecoveryAttempt, before, after service.Observation) bool {
	return core.HealthyRabbitMQObservation(s.view.Profile, after) && after.InstanceID == a.InstanceID && before.RabbitMQ != nil && after.RabbitMQ.StreamID == before.RabbitMQ.StreamID && after.Purpose == "verification" && !after.At.Before(a.At) && after.Address == a.Address
}
func (s *rabbitMQRecoverySession) Close() {
	defer s.podmanRecoverySession.Close()
	if s.attempt.ID == "" {
		return
	}
	attempts := s.provider.base.observer.store.ServiceRecoveryAttempts(s.view.Profile.ID, 100)
	for _, a := range attempts {
		if a.ID == s.attempt.ID && a.State == "verified" && len(a.VerificationIDs) == 2 {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			output, err := s.invoke(ctx, "finalize", a, s.before)
			var result struct {
				Finalized bool `json:"finalized"`
			}
			if err != nil || json.Unmarshal(output, &result) != nil || !result.Finalized {
				_ = s.provider.base.observer.store.RevokeServiceRecovery(s.view.Profile.ID, "RabbitMQ verification journal requires review", s.view.Grant.ID)
			}
			return
		}
	}
}
