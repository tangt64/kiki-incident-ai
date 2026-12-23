package main

import (
	"kiki-incident-ai/internal/core"
	"sort"
	"sync"
	"time"
)

type agentTarget struct {
	Host       string `json:"host"`
	Address    string `json:"address,omitempty"`
	Port       int    `json:"port,omitempty"`
	Registered bool   `json:"registered"`
}
type agentActivity struct {
	ID         string        `json:"id"`
	Role       string        `json:"role"`
	Mode       string        `json:"mode"`
	Action     string        `json:"action"`
	State      string        `json:"state"`
	Targets    []agentTarget `json:"targets"`
	StartedAt  time.Time     `json:"started_at"`
	FinishedAt *time.Time    `json:"finished_at,omitempty"`
}
type agentActivityRegistry struct {
	security    *daybreakService
	mu          sync.Mutex
	active      map[string]agentActivity
	latest      map[string]agentActivity
	store       *core.Store
	credentials *sshCredentialStore
	discussions map[string]agentDiscussionStatus
}

type agentDiscussionStatus struct {
	IncidentID   string   `json:"incident_id,omitempty"`
	Participants []string `json:"participants"`
	Speaker      string   `json:"speaker"`
}

func (a *agentActivityRegistry) beginDiscussion(incidentID string, roles []string) (func(string), func()) {
	if a == nil {
		return func(string) {}, func() {}
	}
	id := agentID("discussion-")
	a.mu.Lock()
	if a.discussions == nil {
		a.discussions = make(map[string]agentDiscussionStatus)
	}
	a.discussions[id] = agentDiscussionStatus{IncidentID: incidentID, Participants: append([]string(nil), roles...)}
	a.mu.Unlock()
	return func(role string) {
			a.mu.Lock()
			v, ok := a.discussions[id]
			if ok {
				v.Speaker = role
				a.discussions[id] = v
			}
			a.mu.Unlock()
		}, func() {
			a.mu.Lock()
			delete(a.discussions, id)
			a.mu.Unlock()
		}
}

func (a *agentActivityRegistry) discussionStatuses() []agentDiscussionStatus {
	result := []agentDiscussionStatus{}
	if a == nil {
		return result
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	keys := make([]string, 0, len(a.discussions))
	for id := range a.discussions {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	for _, id := range keys {
		result = append(result, a.discussions[id])
	}
	return result
}

func (a *agentActivityRegistry) targets(hosts []string) []agentTarget {
	if a == nil {
		return nil
	}
	nodes := map[string]core.NodeStatus{}
	for _, n := range a.store.Nodes() {
		nodes[n.Host] = n
	}
	result := []agentTarget{}
	seen := map[string]bool{}
	for _, host := range hosts {
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		n := nodes[host]
		t := agentTarget{Host: host, Address: n.Address, Registered: n.Registered}
		if n.Registered && n.Address != "" {
			t.Port = 22
			if a.credentials != nil {
				t.Port = a.credentials.get(host).port()
			}
		}
		result = append(result, t)
	}
	return result
}
func (a *agentActivityRegistry) begin(role, mode, action string, targets []agentTarget) func(error) {
	if a == nil {
		return func(error) {}
	}
	v := agentActivity{ID: agentID("activity-"), Role: role, Mode: mode, Action: action, State: "running", Targets: append([]agentTarget{}, targets...), StartedAt: time.Now().UTC()}
	a.mu.Lock()
	if a.active == nil {
		a.active = map[string]agentActivity{}
		a.latest = map[string]agentActivity{}
	}
	a.active[v.ID] = v
	a.mu.Unlock()
	var once sync.Once
	return func(err error) {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			delete(a.active, v.ID)
			v.State = "completed"
			if err != nil {
				v.State = "failed"
			}
			at := time.Now().UTC()
			v.FinishedAt = &at
			if old, ok := a.latest[role]; !ok || old.StartedAt.Before(v.StartedAt) {
				a.latest[role] = v
			}
		})
	}
}
func (a *agentActivityRegistry) snapshot() []agentActivity {
	if a == nil {
		return []agentActivity{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []agentActivity{}
	running := map[string]bool{}
	for _, v := range a.active {
		out = append(out, v)
		running[v.Role] = true
	}
	for role, v := range a.latest {
		if !running[role] {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.Before(out[j].StartedAt) })
	return out
}
func (c *conversationCoordinator) activityTargets(inspections []core.NodeInspection, host string) []agentTarget {
	hosts := []string{}
	for i, item := range inspections {
		if i >= 12 {
			break
		}
		hosts = append(hosts, item.Host)
	}
	if host != "" {
		hosts = append(hosts, host)
	}
	return c.activities.targets(hosts)
}
func (a *agentActivityRegistry) allTargets() []agentTarget {
	if a == nil {
		return nil
	}
	hosts := []string{}
	for _, node := range a.store.Nodes() {
		hosts = append(hosts, node.Host)
	}
	return a.targets(hosts)
}
