package service

import (
	"context"
	"kiki-incident-ai/internal/core"
	"testing"
	"time"
)

func rabbitFixture(t *testing.T) (core.ServiceProfile, RabbitMQSnapshot) {
	t.Helper()
	p, e := core.NormalizedServiceProfile(core.ServiceProfile{ID: "stream", Name: "stream", Resource: core.ResourceRef{Host: "lab", Kind: "rabbitmq-stream", Namespace: "/", Name: "queue"}, RabbitMQ: &core.RabbitMQProfile{Runtime: "native", BrokerNode: "a@host", ClusterName: "cluster", ExpectedVersion: "4.2.9", ExpectedNodes: []string{"a@host", "b@host", "c@host"}, TargetNode: "c@host"}})
	if e != nil {
		t.Fatal(e)
	}
	uid := 0
	clear := true
	epoch, offset, first, segments := int64(1), int64(5), int64(0), int64(1)
	s := RabbitMQSnapshot{CheckedAt: time.Now(), UID: &uid, ClusterName: "cluster", RunningNodes: p.RabbitMQ.ExpectedNodes, Versions: map[string]string{"a@host": "4.2.9", "b@host": "4.2.9", "c@host": "4.2.9"}, AlarmsClear: &clear, PartitionsClear: &clear, QueueType: "stream", Members: []string{"a@host", "b@host"}, StreamID: "generation"}
	for i, n := range s.Members {
		role := "replica"
		if i == 0 {
			role = "writer"
		}
		s.Rows = append(s.Rows, RabbitMQReplicaState{Node: n, Role: role, Epoch: &epoch, Offset: &offset, CommittedOffset: &offset, FirstOffset: &first, Segments: &segments})
	}
	s.ScopeID = core.RabbitMQScopeID(s.ClusterName, p.Resource, s.StreamID)
	return p, s
}
func TestRabbitMQObserverEvidence(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*RabbitMQSnapshot)
		state  string
		ready  bool
	}{
		{"missing-target", func(s *RabbitMQSnapshot) {}, "unhealthy", true},
		{"complete", func(s *RabbitMQSnapshot) {
			s.Members = append(s.Members, "c@host")
			r := s.Rows[1]
			r.Node = "c@host"
			s.Rows = append(s.Rows, r)
		}, "normal", false},
		{"node-down", func(s *RabbitMQSnapshot) { s.RunningNodes = s.RunningNodes[:2] }, "unhealthy", false},
		{"alarm", func(s *RabbitMQSnapshot) { v := false; s.AlarmsClear = &v }, "unhealthy", false},
		{"partition", func(s *RabbitMQSnapshot) { v := false; s.PartitionsClear = &v }, "unhealthy", false},
		{"version-drift", func(s *RabbitMQSnapshot) { s.Versions["b@host"] = "4.2.8" }, "unhealthy", false},
		{"lag", func(s *RabbitMQSnapshot) { v := int64(4); s.Rows[1].Offset = &v; s.Rows[1].CommittedOffset = &v }, "unhealthy", false},
		{"epoch", func(s *RabbitMQSnapshot) { v := int64(2); s.Rows[1].Epoch = &v }, "unhealthy", false},
		{"role-only-fallback", func(s *RabbitMQSnapshot) { s.Rows[1].Epoch = nil }, "unknown", false},
		{"duplicate", func(s *RabbitMQSnapshot) { s.Rows[1].Node = s.Rows[0].Node }, "unknown", false},
		{"two-writers", func(s *RabbitMQSnapshot) { s.Rows[1].Role = "writer" }, "unknown", false},
		{"generation", func(s *RabbitMQSnapshot) { s.StreamID = "recreated" }, "unknown", false},
		{"stale", func(s *RabbitMQSnapshot) { s.CheckedAt = time.Now().Add(-time.Minute) }, "unknown", false},
		{"nonroot", func(s *RabbitMQSnapshot) { v := 1000; s.UID = &v }, "unknown", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, s := rabbitFixture(t)
			c.mutate(&s)
			v, e := (RabbitMQObserver{Read: func(context.Context, core.ServiceProfile) (RabbitMQSnapshot, error) { return s, nil }}).Observe(context.Background(), p)
			if e != nil || v.State != c.state || (v.RabbitMQ != nil && v.RabbitMQ.RecoveryReady) != c.ready {
				t.Fatalf("%+v %v", v, e)
			}
			if core.RecoveryFailureAction(v) != "" && !c.ready {
				t.Fatal("unsafe recovery")
			}
		})
	}
}
