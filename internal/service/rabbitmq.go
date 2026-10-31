package service

import (
	"context"
	"slices"
	"strings"
	"time"
	"unicode"

	"kiki-incident-ai/internal/core"
)

type RabbitMQReplicaState struct {
	Node            string `json:"node"`
	Role            string `json:"role"`
	Epoch           *int64 `json:"epoch"`
	Offset          *int64 `json:"offset"`
	CommittedOffset *int64 `json:"committed_offset"`
	FirstOffset     *int64 `json:"first_offset"`
	Segments        *int64 `json:"segments"`
}

type RabbitMQSnapshot struct {
	CheckedAt       time.Time              `json:"checked_at"`
	UID             *int                   `json:"uid"`
	ClusterName     string                 `json:"cluster_name"`
	RunningNodes    []string               `json:"running_nodes"`
	Versions        map[string]string      `json:"versions"`
	AlarmsClear     *bool                  `json:"alarms_clear"`
	PartitionsClear *bool                  `json:"partitions_clear"`
	QueueType       string                 `json:"queue_type"`
	Members         []string               `json:"members"`
	Rows            []RabbitMQReplicaState `json:"rows"`
	StreamID        string                 `json:"stream_id"`
	ScopeID         string                 `json:"scope_id"`
}

type RabbitMQObserver struct {
	Read func(context.Context, core.ServiceProfile) (RabbitMQSnapshot, error)
}

func sameRabbitMQNodes(a, b []string) bool {
	x, y := append([]string(nil), a...), append([]string(nil), b...)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

func (o RabbitMQObserver) Observe(ctx context.Context, p core.ServiceProfile) (v Observation, err error) {
	v = Observation{ProfileID: p.ID, ProfileVersion: p.Version, Resource: p.Resource, ResourceKey: p.Resource.Key(), At: time.Now().UTC(), ExpectedState: p.ExpectedState,
		State: "unknown", FunctionalState: "unknown", ConfigurationState: "unknown", Limits: []string{"Native stream identity, membership, epoch and offset checks; application producer/consumer I/O is not performed by observation.", "Only one explicitly configured missing replica can be added; unknown or incomplete broker evidence blocks execution."}}
	defer func() { v.CompletedAt = time.Now().UTC() }()
	unknown := func() (Observation, error) {
		v.Error = "RabbitMQ runtime identity or replica evidence unavailable"
		return v, nil
	}
	if p.RabbitMQ == nil || o.Read == nil {
		return unknown()
	}
	s, e := o.Read(ctx, p)
	if e != nil {
		return unknown()
	}
	cfg := p.RabbitMQ
	scope := core.RabbitMQScopeID(s.ClusterName, p.Resource, s.StreamID)
	if s.UID == nil || *s.UID != 0 || s.QueueType != "stream" || s.StreamID == "" || len(s.StreamID) > 2048 || strings.IndexFunc(s.StreamID, unicode.IsControl) >= 0 || s.ScopeID != scope || s.CheckedAt.Before(v.At.Add(-30*time.Second)) || s.CheckedAt.After(time.Now().Add(5*time.Second)) || s.AlarmsClear == nil || s.PartitionsClear == nil || len(s.Members) == 0 || len(s.Members) > 7 || len(s.Rows) != len(s.Members) {
		return unknown()
	}
	memberSet, rowSet := map[string]bool{}, map[string]bool{}
	for _, node := range s.Members {
		if memberSet[node] || !slices.Contains(cfg.ExpectedNodes, node) {
			return unknown()
		}
		memberSet[node] = true
	}
	var writer *RabbitMQReplicaState
	for i := range s.Rows {
		r := &s.Rows[i]
		if !memberSet[r.Node] || rowSet[r.Node] || (r.Role != "writer" && r.Role != "replica") || r.Epoch == nil || r.Offset == nil || r.CommittedOffset == nil || r.FirstOffset == nil || r.Segments == nil || *r.Epoch < 1 || *r.Offset < -1 || *r.CommittedOffset < -1 || *r.Offset < *r.CommittedOffset || *r.FirstOffset < 0 || *r.Segments < 1 {
			return unknown()
		}
		rowSet[r.Node] = true
		if r.Role == "writer" {
			if writer != nil {
				return unknown()
			}
			writer = r
		}
	}
	if writer == nil {
		return unknown()
	}
	configuration := s.ClusterName == cfg.ClusterName && len(s.Versions) == len(cfg.ExpectedNodes)
	for _, node := range cfg.ExpectedNodes {
		configuration = configuration && s.Versions[node] == cfg.ExpectedVersion
	}
	synchronized := true
	for _, r := range s.Rows {
		synchronized = synchronized && *r.Epoch == *writer.Epoch && *r.Offset >= *writer.CommittedOffset
	}
	cluster := sameRabbitMQNodes(s.RunningNodes, cfg.ExpectedNodes) && *s.AlarmsClear && *s.PartitionsClear
	missing := []string{}
	for _, node := range cfg.ExpectedNodes {
		if !memberSet[node] {
			missing = append(missing, node)
		}
	}
	clear := configuration && cluster && synchronized
	ready := clear && len(missing) == 1 && missing[0] == cfg.TargetNode
	v.UID = s.UID
	v.Owner = "root"
	v.InstanceID = s.ScopeID
	v.RuntimeVerified = true
	v.ConfigurationState = "valid"
	if !configuration {
		v.ConfigurationState = "drift"
	}
	v.RabbitMQ = &core.RabbitMQObservation{StreamID: s.StreamID, TargetNode: cfg.TargetNode, Members: append([]string(nil), s.Members...), Writer: writer.Node, Epoch: *writer.Epoch, CommittedOffset: *writer.CommittedOffset, RecoveryReady: ready}
	for _, r := range s.Rows {
		v.RabbitMQ.Running = append(v.RabbitMQ.Running, r.Node)
	}
	v.State = "unhealthy"
	v.FunctionalState = "failed"
	v.RuntimeState = "blocked"
	if clear {
		v.RuntimeState = "replica_missing"
	}
	if clear && len(missing) == 0 {
		v.State = "normal"
		v.FunctionalState = "passed"
		v.RuntimeState = "replicated"
	}
	for _, f := range []struct {
		code, area string
		passed     bool
		detail     string
	}{
		{"rabbitmq.configuration", "configuration", configuration, "Exact cluster name and reviewed broker versions"},
		{"rabbitmq.cluster", "runtime", cluster, "All configured nodes running, no alarms or partitions"},
		{"rabbitmq.replica_sync", "runtime", synchronized, "One writer and live matching epoch/offset evidence for every existing member"},
		{"rabbitmq.replica_membership", "runtime", len(missing) == 0, "All configured replicas must be present; only the explicit missing target is eligible"},
	} {
		state := "failed"
		if f.passed {
			state = "passed"
		}
		v.Findings = append(v.Findings, core.ServiceFinding{Code: f.code, Area: f.area, State: state, Detail: f.detail})
	}
	v.Checks = []core.ServiceCheckResult{{Kind: "rabbitmq-replication", From: "node", State: v.FunctionalState, At: time.Now().UTC(), Detail: "Fresh cluster, stream generation, membership and replica counters"}}
	return v, nil
}
