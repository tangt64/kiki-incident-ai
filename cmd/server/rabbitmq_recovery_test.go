package main

import (
	"context"
	"encoding/json"
	"errors"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/service"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRabbitMQRecoveryProviderGatesAndVerification(t *testing.T) {
	for _, scenario := range []string{"verified", "sudo", "no-sudo", "disabled", "paused", "revoked", "unknown-command", "changed-generation", "finalize-failed"} {
		t.Run(scenario, func(t *testing.T) {
			o, _ := newPodmanTestObserver(t)
			user := "root"
			if scenario == "sudo" || scenario == "no-sudo" {
				user = "operator"
			}
			p, err := o.store.SaveServiceProfile(core.ServiceProfile{ID: "mq", Name: "mq", CredentialProfile: user, Resource: core.ResourceRef{Host: "node", Kind: "rabbitmq-stream", Namespace: "/", Name: "queue"}, Mode: "autonomous", ObservationEnabled: true, Recovery: core.RecoveryPolicy{Enabled: true, AllowedActions: []string{"add_replica"}, FailureThreshold: 1, VerifyTimeoutSeconds: 5, VerifyIntervalSeconds: 1}, RabbitMQ: &core.RabbitMQProfile{Runtime: "native", BrokerNode: "a@host", ClusterName: "cluster", ExpectedVersion: "4.2.9", ExpectedNodes: []string{"a@host", "b@host", "c@host"}, TargetNode: "c@host", UseSudo: scenario == "sudo"}})
			if err != nil {
				t.Fatal(err)
			}
			auto, err := openAutomationSettings(filepath.Join(t.TempDir(), "policy.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err = auto.save(automationConfig{Enabled: true, Mode: "autonomous", Hosts: []string{"node"}, PolicyVersion: "p", PolicyApprovedBy: "admin", PolicyApprovedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			runtime := newServiceRecovery(o, auto, true)
			provider := runtime.engine.Providers["rabbitmq-stream"].(*rabbitMQRecoveryProvider)
			executed, finalized := 0, 0
			o.remote = func(_ context.Context, _ string, c sshCredential, args ...string) ([]byte, error) {
				if c.User != user || len(args) != 1 || len(args[0]) > 30000 {
					t.Error("wrong identity or oversized command")
				}
				req := decodeRecoveryCommand(t, args[0])
				if req["operation"] != "inspect" {
					t.Fatal("observation mutated", req)
				}
				uid := 0
				yes := true
				epoch, offset, zero, one := int64(1), int64(5), int64(0), int64(1)
				members := []string{"a@host", "b@host"}
				if executed > 0 {
					members = append(members, "c@host")
				}
				generation := "stream1"
				if scenario == "changed-generation" && executed > 0 {
					generation = "stream2"
				}
				snapshot := service.RabbitMQSnapshot{CheckedAt: time.Now(), UID: &uid, ClusterName: "cluster", RunningNodes: p.RabbitMQ.ExpectedNodes, Versions: map[string]string{"a@host": "4.2.9", "b@host": "4.2.9", "c@host": "4.2.9"}, AlarmsClear: &yes, PartitionsClear: &yes, QueueType: "stream", Members: members, StreamID: generation, ScopeID: core.RabbitMQScopeID("cluster", p.Resource, generation)}
				for i, n := range members {
					role := "replica"
					if i == 0 {
						role = "writer"
					}
					snapshot.Rows = append(snapshot.Rows, service.RabbitMQReplicaState{Node: n, Role: role, Epoch: &epoch, Offset: &offset, CommittedOffset: &offset, FirstOffset: &zero, Segments: &one})
				}
				return json.Marshal(snapshot)
			}
			provider.remote = func(_ context.Context, _ string, c sshCredential, args ...string) ([]byte, error) {
				if (user != "root") != strings.HasPrefix(args[0], "sudo -n -H -u root -- ") {
					t.Error("implicit privilege fallback")
				}
				req := decodeRecoveryCommand(t, args[0])
				if req["operation"] == "finalize" {
					finalized++
					if scenario == "finalize-failed" {
						return nil, errors.New("lost ack")
					}
					return []byte(`{"finalized":true}`), nil
				}
				executed++
				if req["stream_id"] != "stream1" || req["grant_id"] == "" || req["attempt_id"] == "" {
					t.Error("unbound plan", req)
				}
				if scenario == "unknown-command" {
					return nil, errors.New("lost SSH ack")
				}
				return json.Marshal(map[string]any{"command_succeeded": true, "action": "add_replica", "uid": 0, "scope_id": req["scope_id"], "target_node": "c@host"})
			}
			if _, err = o.inspect(context.Background(), p.ID); err != nil {
				t.Fatal(err)
			}
			v := o.store.ServiceRecoveryView(p.ID)
			if scenario == "no-sudo" {
				if v.Observation.RuntimeVerified {
					t.Fatal("missing sudo policy observed privileged broker")
				}
				return
			}
			_, err = o.store.GrantServiceRecovery(core.ServiceRecoveryGrant{ProfileID: p.ID, ProfileVersion: p.Version, ObservationID: v.Observation.ID, ResourceKey: p.Resource.Key(), Address: v.Observation.Address, InstanceID: v.Observation.InstanceID, UID: 0, ConnectionUser: user, CredentialBinding: credentialBinding(sshCredential{User: user}), ApprovedBy: "admin", ExpiresAt: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "disabled" {
				runtime.provider.enabled = false
			}
			if scenario == "paused" {
				cfg := auto.get()
				cfg.Paused = true
				_ = auto.save(cfg)
			}
			if scenario == "revoked" {
				_ = o.store.RevokeServiceRecovery(p.ID, "admin")
			}
			runtime.engine.MaxDuration = 500 * time.Millisecond
			runtime.engine.Wait = func(ctx context.Context, _ time.Duration) error { return serviceTestWait(ctx, 5*time.Millisecond) }
			a, err := runtime.engine.Recover(context.Background(), p.ID)
			success := scenario == "verified" || scenario == "sudo" || scenario == "finalize-failed"
			if success {
				if err != nil || a.State != "verified" || len(a.VerificationIDs) != 2 || executed != 1 || finalized != 1 {
					t.Fatal(a, err, executed, finalized)
				}
			} else if err == nil || a.State == "verified" {
				t.Fatal("unsafe execution", a, err)
			}
			if scenario == "no-sudo" || scenario == "disabled" || scenario == "paused" || scenario == "revoked" {
				if executed != 0 {
					t.Fatal("gate bypass")
				}
			}
			if scenario == "unknown-command" || scenario == "changed-generation" || scenario == "finalize-failed" {
				if o.store.ServiceRecoveryView(p.ID).Grant.RevokedAt.IsZero() {
					t.Fatal("uncertain journal can replay")
				}
			}
			if len(o.store.NodeWorkStatus()) != 0 {
				t.Fatal("node gate leaked")
			}
		})
	}
}
