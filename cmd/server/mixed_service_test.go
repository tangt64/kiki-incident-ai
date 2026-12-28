package main

import (
	"context"
	"kiki-incident-ai/internal/core"
	"strings"
	"testing"
	"time"
)

func TestMixedServiceRequiresIndependentProof(t *testing.T) {
	c, id, _ := autonomyFixture(t, "autonomous")
	i, _ := c.store.Get(id)
	i.Evidence = append(i.Evidence, core.Evidence{Message: "HTTP 연결 실패"})
	i.Status = "analyzed"
	i.ResponseDecision = &core.ResponseDecision{Need: "required", ServiceState: "failed", Source: "ssh-systemd", CheckedAt: time.Now(), Address: "127.0.0.1", EvidenceCount: len(i.Evidence)}
	s := c.runbooks
	if !mixedService(i) {
		t.Fatal("missed HTTP failure")
	}
	if p, _ := remediationFor(i, s); p.Kind != "inspect-only" {
		t.Fatal(p.Kind)
	}
	o, err := openOperations(t.TempDir()+"/ops", s)
	if err != nil {
		t.Fatal(err)
	}
	s.operations = o
	for _, f := range []fleetProfile{{Service: "wrong.service", HealthPort: 8080}, {Service: i.Unit, HealthPort: 8080, HealthPath: "/;id"}, {Service: i.Unit}} {
		o.disk.Profiles[i.Host] = f
		if p, _ := remediationFor(i, s); p.Kind != "inspect-only" {
			t.Fatal("unbound endpoint")
		}
	}
	o.disk.Profiles[i.Host] = fleetProfile{Service: i.Unit, HealthPort: 8080, HealthPath: "/health"}
	if p, _ := remediationFor(i, s); p.Kind != "service-restart-review" {
		t.Fatal("mixed recovery missing")
	}
	task := core.GeneratedTask{Host: i.Host, Unit: i.Unit, IncidentID: id}
	for _, seq := range [][]string{{"503"}, {"302"}, {"200", "503"}, {"200", "204"}} {
		n := 0
		read := func(ctx context.Context, tg core.GeneratedTask, args ...string) ([]byte, error) {
			if args[len(args)-1] != "http://127.0.0.1:8080/health" {
				t.Fatal(args)
			}
			n++
			return []byte(seq[n-1]), nil
		}
		_, ok := s.mixedProof(context.Background(), i, task, read)
		if ok != (seq[len(seq)-1] == "204") || n != len(seq) {
			t.Fatal(seq, n, ok)
		}
	}
	if !strings.Contains(discussionEvidence(nil, i, remediationPlan{}), "independent_checks") {
		t.Fatal("cause context missing")
	}
	i.Evidence = append(i.Evidence, core.Evidence{Message: "no space left on device"})
	if s.mixedEndpoint(i) != "" {
		t.Fatal("additional disk failure ignored")
	}
}

func TestResourceProof(t *testing.T) {
	task := core.GeneratedTask{Unit: "container-api.service"}
	i := core.Incident{Unit: task.Unit, Evidence: []core.Evidence{{Message: "memory pressure · disk usage / 91% · container api exited"}}}
	r := resources(i)
	if !r.memory || !r.disk || !r.container || r.unknown {
		t.Fatal(r)
	}
	for _, tc := range []struct {
		mem, df, ctr string
		pre, pass    bool
	}{
		{"250", "80%", "api exited unhealthy", true, true},
		{"250", "80%", "api running healthy", false, true},
		{"199", "80%", "api running healthy", false, false},
		{"250", "85%", "api exited unhealthy", true, false},
		{"250", "84%", "api running unhealthy", false, false},
		{"250", "84%", "other running healthy", false, false},
		{"250", "84%", "api running healthy", true, false},
		{"250", "bad", "api running healthy", false, false},
	} {
		read := func(_ context.Context, _ core.GeneratedTask, a ...string) ([]byte, error) {
			return []byte(map[string]string{"cat": "MemTotal: 1000 kB\nMemAvailable: " + tc.mem + " kB", "df": "dev 1 2 3 " + tc.df + " /", "podman": tc.ctr}[a[0]]), nil
		}
		if note := r.probe(context.Background(), task, read, tc.pre); (note == "") != tc.pass {
			t.Errorf("%+v %s", tc, note)
		}
	}
	for _, v := range []string{"container other exited", "disk usage /var 99%", "OOM killed", "no space left on device"} {
		i.Evidence[0].Message = v
		if !resources(i).unknown {
			t.Error(v)
		}
	}
}
