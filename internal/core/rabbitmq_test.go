package core

import (
	"path/filepath"
	"testing"
	"time"
)

func rabbitProfile(t *testing.T) ServiceProfile {
	t.Helper()
	p, e := NormalizedServiceProfile(ServiceProfile{ID: "mq", Name: "mq", Resource: ResourceRef{Host: "node", Kind: "rabbitmq-stream", Name: "queue", Namespace: "/"}, Mode: "autonomous", ObservationEnabled: true, Recovery: RecoveryPolicy{Enabled: true, AllowedActions: []string{"add_replica"}, FailureThreshold: 1}, RabbitMQ: &RabbitMQProfile{Runtime: "native", BrokerNode: "a@host", ClusterName: "cluster", ExpectedVersion: "4.2.9", ExpectedNodes: []string{"a@host", "b@host", "c@host"}, TargetNode: "c@host"}})
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func TestRabbitMQProfileScopeAndValidation(t *testing.T) {
	p := rabbitProfile(t)
	alias := cloneProfile(p)
	alias.ID = "alias"
	alias.RabbitMQ.BrokerNode = "b@host"
	alias, _ = NormalizedServiceProfile(alias)
	if p.Resource.Key() != alias.Resource.Key() {
		t.Fatal("broker alias bypasses shared queue budget")
	}
	q := cloneProfile(p)
	q.Resource.Namespace = "other"
	q, _ = NormalizedServiceProfile(q)
	if p.Resource.Key() == q.Resource.Key() {
		t.Fatal("vhost collision")
	}
	for _, change := range []func(*ServiceProfile){func(p *ServiceProfile) { p.RabbitMQ.ExpectedVersion = "3.13.7" }, func(p *ServiceProfile) { p.RabbitMQ.ExpectedNodes[1] = p.RabbitMQ.ExpectedNodes[0] }, func(p *ServiceProfile) { p.RabbitMQ.TargetNode = "other@host" }, func(p *ServiceProfile) { p.Resource.Namespace = "" }, func(p *ServiceProfile) { p.Recovery.AllowedActions = []string{"restart"} }, func(p *ServiceProfile) {
		p.RabbitMQ.Runtime = "docker"
		p.RabbitMQ.Container = "mq"
		p.RabbitMQ.ContainerMode = "rootless"
		p.RabbitMQ.ContainerOwner = "alice"
	}} {
		q := cloneProfile(p)
		change(&q)
		if _, e := NormalizedServiceProfile(q); e == nil {
			t.Fatal("invalid RabbitMQ policy accepted", q)
		}
	}
	if p.RabbitMQ.ExpectedNodes[1] != "b@host" {
		t.Fatal("clone modified original")
	}
	old := ResourceRef{Host: "node", Kind: "podman-container", Name: "web", Mode: "rootless", Owner: "alice"}
	if old.Key() == "" {
		t.Fatal("old resource broken")
	}
}
func TestRabbitMQUncertainAndRestartRevokeApproval(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(map[bool]string{true: "restart", false: "failure"}[restart], func(t *testing.T) {
			s, e := Open(filepath.Join(t.TempDir(), "state.json"))
			if e != nil {
				t.Fatal(e)
			}
			_, _ = s.RegisterNode("node", "192.0.2.10")
			p, e := s.SaveServiceProfile(rabbitProfile(t))
			if e != nil {
				t.Fatal(e)
			}
			uid := 0
			o := ServiceObservation{ProfileID: p.ID, ProfileVersion: p.Version, Resource: p.Resource, ResourceKey: p.Resource.Key(), Address: "192.0.2.10", At: time.Now(), CompletedAt: time.Now(), Purpose: "watch", State: "unhealthy", FunctionalState: "failed", ConfigurationState: "valid", RuntimeVerified: true, UID: &uid, RabbitMQ: &RabbitMQObservation{StreamID: "generation", TargetNode: "c@host", RecoveryReady: true}}
			o.InstanceID = RabbitMQScopeID("cluster", p.Resource, "generation")
			o, e = s.SaveServiceObservation(o)
			if e != nil {
				t.Fatal(e)
			}
			g, e := s.GrantServiceRecovery(ServiceRecoveryGrant{ProfileID: p.ID, ProfileVersion: p.Version, ObservationID: o.ID, ResourceKey: p.Resource.Key(), Address: o.Address, InstanceID: o.InstanceID, UID: 0, ConnectionUser: "root", CredentialBinding: "credential", ApprovedBy: "admin", ExpiresAt: time.Now().Add(time.Hour)})
			if e != nil {
				t.Fatal(e)
			}
			a, e := s.ReserveServiceRecovery(p.ID, p.Version, o.ID, g.ID, "credential")
			if e != nil {
				t.Fatal(e)
			}
			if restart {
				s, e = Open(s.path)
			} else {
				_, e = s.FinishServiceRecovery(a.ID, "failed", "unknown", nil)
			}
			if e != nil {
				t.Fatal(e)
			}
			v := s.ServiceRecoveryView(p.ID)
			if v.Grant.RevokedAt.IsZero() || v.Budget.Attempts != 1 {
				t.Fatal("uncertain topology outcome can replay", v)
			}
		})
	}
}
