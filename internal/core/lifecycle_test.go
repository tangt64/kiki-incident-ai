package core

import (
	"path/filepath"
	"testing"
	"time"
)

func TestResourceAuditBoundaries(t *testing.T) {
	now := time.Now().UTC()
	for _, provider := range []string{"openstack", "kubernetes", "container", "linux"} {
		t.Run(provider, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "store.json")
			s, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.RegisterNode("portal", "192.0.2.4"); err != nil {
				t.Fatal(err)
			}
			n := s.Nodes()[0]
			original, err := s.RecordServiceFailure("portal", "user@1002.service", Evidence{Time: now, Source: "systemd", Message: "other"})
			if err != nil {
				t.Fatal(err)
			}
			r := ResourceIdentity{provider, "scope", "immutable", "first"}
			v := ResourceOutcome{Resource: r, Audit: r, State: "deleted", Name: "demo1", Request: "request", Failure: "SSH-HTTP-503", FailedAt: now.Add(-time.Hour), Requested: now.Add(-time.Minute), Deleted: now.Add(-45 * time.Second), Completed: now.Add(-30 * time.Second), Observed: now, Confirmed: true, Actor: "user-1", AuditID: "audit", DeleteEvent: "provider-delete"}
			for _, change := range []func(*ResourceOutcome){
				func(x *ResourceOutcome) { x.Audit.UID = "other" }, func(x *ResourceOutcome) { x.Audit.Scope = "other" }, func(x *ResourceOutcome) { x.Audit.Generation = "new" }, func(x *ResourceOutcome) { x.Confirmed = false }, func(x *ResourceOutcome) { x.State = "unknown" }, func(x *ResourceOutcome) { x.DeleteEvent = "" }, func(x *ResourceOutcome) { x.Deleted = x.FailedAt }, func(x *ResourceOutcome) { x.Observed = now.Add(-time.Hour) }, func(x *ResourceOutcome) { x.Actor = "" }} {
				bad := v
				change(&bad)
				if bad.Intentional(now) {
					t.Fatal("unsafe closure")
				}
			}
			var id string
			for j, state := range []string{"created", "running", "stopped", "recreated", "deleted"} {
				v.State = state
				v.Observed = now.Add(time.Duration(j-4) * time.Second)
				i, changed, e := s.ReconcileResource(n, v)
				if e != nil || !changed || id != "" && id != i.ID {
					t.Fatal(state, e)
				}
				id = i.ID
				if (i.Status == "resolved") != (state == "deleted") {
					t.Fatal(state)
				}
			}
			if _, changed, e := s.ReconcileResource(n, v); e != nil || changed {
				t.Fatal("duplicate")
			}
			v.Resource.Generation = "second"
			i, _, e := s.ReconcileResource(n, v)
			if e != nil || i.ID == id || i.Status == "resolved" {
				t.Fatal("recreated")
			}
			s, e = Open(path)
			if e != nil {
				t.Fatal(e)
			}
			item, ok := s.Get(id)
			if !ok || item.Resource == nil || RAGKnowledgeIndex(item) != 0 || len(item.Feedback) != 1 || len(item.Evidence) != 1 || len(item.RunbookRuns) > 0 {
				t.Fatal("history or knowledge missing")
			}
			if parent, _ := s.Get(original.ID); parent.Status != "open" || parent.Evidence[0].Message != "other" {
				t.Fatal("parent changed")
			}
		})
	}
}
