package core

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pruneFixture(t *testing.T) (*Store, PruneOptions) {
	t.Helper()
	s, e := Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	old := time.Now().UTC().AddDate(0, 0, -90)
	s.state.RemovedNodes = map[string]bool{"old": true, "other": true}
	s.state.RemovedNodeTimes = map[string]time.Time{"old": old, "other": old}
	s.state.Incidents = []Incident{{ID: "delete", Host: "old", Status: "open", LastSeen: old}, {ID: "kb", Host: "other", Status: "resolved", LastSeen: old, Feedback: []Feedback{{Verified: true, Resolution: "keep"}}}}
	s.state.GeneratedTasks = []GeneratedTask{{ID: "task", IncidentID: "delete", Host: "old", CreatedAt: old}}
	s.state.Events = []Event{{ID: "event", Host: "old", Time: old}}
	s.state.Inspections = []NodeInspection{{ID: "check", Host: "old", At: old}}
	if e = s.save(); e != nil {
		t.Fatal(e)
	}
	return s, PruneOptions{Hosts: []string{"old", "other"}, Before: time.Now().UTC().AddDate(0, 0, -30)}
}
func writePruneArchive(t *testing.T, s *Store, name string, events []Event) {
	t.Helper()
	dir := s.path + ".event-archives"
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	f, e := os.Create(filepath.Join(dir, name))
	if e != nil {
		t.Fatal(e)
	}
	z := gzip.NewWriter(f)
	if e = json.NewEncoder(z).Encode(events); e != nil {
		t.Fatal(e)
	}
	z.Close()
	f.Close()
}
func TestPrunePreviewExportApplyProtectsKnowledgeAndMixedArchives(t *testing.T) {
	s, o := pruneFixture(t)
	old := s.state.Events[0]
	writePruneArchive(t, s, "events-old.json.gz", []Event{old})
	writePruneArchive(t, s, "events-mixed.json.gz", []Event{old, {ID: "keep", Host: "current", Time: old.Time}})
	p, e := s.PreviewPrune(o)
	if e != nil || p.Incidents != 1 || p.Protected != 1 || p.Tasks != 1 || len(p.Files) != 1 {
		t.Fatalf("%+v %v", p, e)
	}
	if len(s.state.Incidents) != 2 {
		t.Fatal("preview mutated")
	}
	if _, e = s.ApplyPrune(o, p.Token, "", "admin"); e == nil {
		t.Fatal("no export accepted")
	}
	id, e := s.ExportPrune(o, p.Token)
	if e != nil {
		t.Fatal(e)
	}
	f, e := s.OpenPruneExport(id)
	if e != nil {
		t.Fatal(e)
	}
	z, e := gzip.NewReader(f)
	if e != nil {
		t.Fatal(e)
	}
	r := tar.NewReader(z)
	found := false
	for {
		h, e := r.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		if h.Name == "state.json" {
			var snap State
			if e = json.NewDecoder(r).Decode(&snap); e != nil {
				t.Fatal(e)
			}
			found = len(snap.Incidents) == 2
		}
	}
	z.Close()
	f.Close()
	if !found {
		t.Fatal("export missing state")
	}
	a, e := s.ApplyPrune(o, p.Token, id, "admin")
	if e != nil || a.Incidents != 1 || len(a.Warnings) > 0 {
		t.Fatal(a, e)
	}
	reopened, e := Open(s.path)
	if e != nil {
		t.Fatal(e)
	}
	if len(reopened.state.Incidents) != 1 || reopened.state.Incidents[0].ID != "kb" || len(reopened.state.GeneratedTasks) != 0 || len(reopened.state.PruneHistory) != 1 || !reopened.IsNodeRemoved("old") {
		t.Fatal("state or audit/tombstone lost")
	}
	if _, e = os.Stat(filepath.Join(s.path+".event-archives", "events-mixed.json.gz")); e != nil {
		t.Fatal("mixed archive removed")
	}
	if _, e = os.Stat(filepath.Join(s.path+".event-archives", "events-old.json.gz")); !os.IsNotExist(e) {
		t.Fatal("selected archive survived", e)
	}
}
func TestPruneRejectsChangedPreviewAndTamperedExport(t *testing.T) {
	s, o := pruneFixture(t)
	p, _ := s.PreviewPrune(o)
	id, e := s.ExportPrune(o, p.Token)
	if e != nil {
		t.Fatal(e)
	}
	s.state.Incidents[0].Diagnosis = "new diagnosis"
	if _, e = s.ApplyPrune(o, p.Token, id, "admin"); e == nil {
		t.Fatal("stale plan accepted")
	}
	p, _ = s.PreviewPrune(o)
	id, e = s.ExportPrune(o, p.Token)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(s.path+".prune-exports", id+".tar.gz"), []byte("corrupt"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = s.ApplyPrune(o, p.Token, id, "admin"); e == nil {
		t.Fatal("corrupt backup accepted")
	}
	if len(s.state.Incidents) != 2 {
		t.Fatal("failed apply mutated")
	}
}
func TestPruneProtectsUnknownRemovalActiveAndReferencedRecords(t *testing.T) {
	for _, kind := range []string{"unknown", "active", "interrupted", "reference", "parent", "remote", "analysis", "service"} {
		t.Run(kind, func(t *testing.T) {
			s, o := pruneFixture(t)
			switch kind {
			case "unknown":
				delete(s.state.RemovedNodeTimes, "old")
			case "active":
				s.state.GeneratedTasks[0].Activity = "executing"
			case "interrupted":
				s.state.GeneratedTasks[0].Activity = "interrupted"
			case "reference":
				s.state.Incidents[1].Related = []string{"delete"}
			case "parent":
				s.state.GeneratedTasks = append(s.state.GeneratedTasks, GeneratedTask{ID: "child", IncidentID: "kb", ParentTaskID: "task"})
			case "remote":
				release, e := s.AcquireNodeWork(context.Background(), "old", "old:22", "check")
				if e != nil {
					t.Fatal(e)
				}
				defer release()
			case "analysis":
				s.state.AnalysisJobs = []AnalysisJob{{ID: "job", Host: "old", State: "running"}}
			case "service":
				s.state.ServiceProfiles = []ServiceProfile{{ID: "profile", Resource: ResourceRef{Host: "old"}}}
			}
			p, e := s.PreviewPrune(o)
			if e != nil || p.Incidents != 0 {
				t.Fatalf("%+v %v", p, e)
			}
			if kind == "unknown" {
				o.IncludeUnknown = true
				p, e = s.PreviewPrune(o)
				if e != nil || p.Incidents != 1 {
					t.Fatal(p, e)
				}
			}
		})
	}
}
func TestPruneSaveFailureRollsBack(t *testing.T) {
	s, o := pruneFixture(t)
	p, _ := s.PreviewPrune(o)
	id, e := s.ExportPrune(o, p.Token)
	if e != nil {
		t.Fatal(e)
	}
	original := s.path
	if e = os.Rename(original, original+".original"); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(original, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = s.ApplyPrune(o, p.Token, id, "admin"); e == nil {
		t.Fatal("save failure expected")
	}
	if len(s.state.Incidents) != 2 || len(s.state.PruneHistory) != 0 {
		t.Fatal("failed commit changed state")
	}
}
func TestNodeIdentitySurvivesRestartAndSeparatesReregistration(t *testing.T) {
	s, e := Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	n, e := s.RegisterNode("node", "192.0.2.1")
	if e != nil {
		t.Fatal(e)
	}
	ev := Evidence{Source: "systemd", Time: time.Now().UTC(), Message: "app.service failed"}
	a, e := s.RecordServiceFailure(n.Host, "app.service", ev)
	if e != nil {
		t.Fatal(e)
	}
	s, e = Open(s.path)
	if e != nil || s.nodeIDLocked(n.Host) != n.ID {
		t.Fatal("identity not persisted", e)
	}
	if e = s.RemoveNode(n.Host); e != nil {
		t.Fatal(e)
	}
	if s.state.RemovedNodeTimes[n.Host].IsZero() {
		t.Fatal("removal time missing")
	}
	n2, e := s.RegisterNode(n.Host, n.Address)
	if e != nil || n.ID == n2.ID {
		t.Fatal(n2, e)
	}
	b, e := s.RecordServiceFailure(n.Host, "app.service", ev)
	if e != nil || a.ID == b.ID || b.NodeID != n2.ID {
		t.Fatal(a, b, e)
	}
	scope, _ := IncidentScopeForNode(a, NodeStatus{Host: n.Host, NodeID: n2.ID, Registered: true}, time.Now())
	if scope != "history" {
		t.Fatal(scope)
	}
	if _, e = s.OpenPruneExport("../escape"); e == nil {
		t.Fatal("invalid path accepted")
	}
}
func TestOutputRetentionAlsoExpiresTaskCopy(t *testing.T) {
	s, _ := pruneFixture(t)
	old := time.Now().AddDate(0, 0, -90)
	output := strings.Repeat("output", 100)
	run := RunbookRun{At: old, Output: output}
	s.state.Incidents[0].Status = "resolved"
	s.state.Incidents[0].VerifiedAt = &old
	s.state.Incidents[0].RunbookRuns = []RunbookRun{run}
	s.state.GeneratedTasks[0].Runs = []RunbookRun{run}
	n, _, e := s.RetainRunOutput(time.Now().AddDate(0, 0, -30), true)
	if e != nil || n != 2 || s.state.GeneratedTasks[0].Runs[0].Output != expiredRunOutput {
		t.Fatal(n, e)
	}
}
func TestPruneProtectsEvidenceAndTaskReferencesFromSurvivors(t *testing.T) {
	for _, kind := range []string{"evidence", "task"} {
		t.Run(kind, func(t *testing.T) {
			s, o := pruneFixture(t)
			s.state.Incidents[0].Evidence = []Evidence{{EventID: "ev-ref"}}
			m := AgentMessage{Host: "current", At: time.Now()}
			if kind == "evidence" {
				m.Grounding = &AnswerGrounding{EvidenceIDs: []string{"ev-ref"}}
			} else {
				m.RoundID = "task"
			}
			s.state.AgentMessages = []AgentMessage{m}
			p, e := s.PreviewPrune(o)
			if e != nil || p.Incidents != 0 {
				t.Fatal(p, e)
			}
		})
	}
}
func TestReregisteredNodeRejectsOldInspectionAndJournalReplay(t *testing.T) {
	s, e := Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	n, _ := s.RegisterNode("node", "192.0.2.1")
	s.RemoveNode("node")
	n2, _ := s.RegisterNode("node", "192.0.2.1")
	if _, e = s.SaveInspection(NodeInspection{NodeID: n.ID, Host: "node", At: time.Now()}); e == nil {
		t.Fatal("old inspection relabeled")
	}
	id := s.eventNodeIDLocked("node", time.Now().Add(-time.Hour))
	if id == n2.ID || id == "" {
		t.Fatal("historical replay relabeled current")
	}
}
func TestPruneSnapshotIsIndependentAndArchiveChangesRequireNewPreview(t *testing.T) {
	s, o := pruneFixture(t)
	writePruneArchive(t, s, "events-one.json.gz", s.state.Events)
	p, e := s.PreviewPrune(o)
	if e != nil {
		t.Fatal(e)
	}
	copy, e := s.pruneSnapshot()
	if e != nil {
		t.Fatal(e)
	}
	s.state.Incidents[0].Diagnosis = "new"
	if copy.state.Incidents[0].Diagnosis != "" {
		t.Fatal("snapshot shares live records")
	}
	s.state.Incidents[0].Diagnosis = ""
	id, e := s.ExportPrune(o, p.Token)
	if e != nil {
		t.Fatal(e)
	}
	writePruneArchive(t, s, "events-one.json.gz", []Event{{Host: "current", Time: time.Now()}})
	if _, e = s.ApplyPrune(o, p.Token, id, "admin"); e == nil {
		t.Fatal("changed archive selection accepted")
	}
	if len(s.state.Incidents) != 2 {
		t.Fatal("changed apply deleted records")
	}
}

func TestPruneFleetAndRefreshWithoutRevivingDeletedHosts(t *testing.T) {
	s, o := pruneFixture(t)
	old := s.state.Events[0].Time
	s.state.RemovedNodes["empty"] = true
	s.state.Inspections = append(s.state.Inspections, NodeInspection{Host: "other", ID: "preserved", At: old})
	s.state.Events = append(s.state.Events, Event{Host: "current", ID: "keep", Time: old})
	for n := 0; n < 120; n++ {
		h := fmt.Sprintf("old-%03d", n)
		s.state.RemovedNodes[h] = true
		s.state.RemovedNodeTimes[h] = old
		s.state.Events = append(s.state.Events, Event{Host: h, ID: h, Time: old})
	}
	nodes := s.RemovedNodeHistory()
	if len(nodes) != 121 || len(s.RemovedNodeArchiveCandidates()) != 123 {
		t.Fatalf("unexpected candidates %d", len(nodes))
	}
	o.Hosts = nil
	for _, n := range nodes {
		o.Hosts = append(o.Hosts, n.Host)
	}
	plan, err := s.PreviewPrune(o)
	if err != nil || plan.Events != 121 || plan.Incidents != 1 {
		t.Fatal(err, plan.Events, plan.Incidents)
	}
	id, err := s.ExportPrune(o, plan.Token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.ApplyPrune(o, plan.Token, id, "test"); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(s.path)
	if err != nil {
		t.Fatal(err)
	}
	if len(reopened.state.Inspections) != 1 || reopened.state.Inspections[0].ID != "preserved" || len(reopened.RemovedNodeHistory()) != 0 || !reopened.IsNodeRemoved("old") || len(reopened.state.Events) != 1 || reopened.state.Events[0].ID != "keep" || len(reopened.state.Incidents) != 1 || reopened.state.Incidents[0].ID != "kb" {
		t.Fatal("list, active event, knowledge or tombstone mismatch")
	}
	empty, err := reopened.PreviewPrune(o)
	if err != nil || empty.hasTargets() {
		t.Fatal(err)
	}
	if _, err = reopened.ExportPrune(o, empty.Token); err == nil {
		t.Fatal("empty selection should not generate a backup")
	}
}

func TestPruneProtectsRecentMessagesAndReregisteredNodes(t *testing.T) {
	s, o := pruneFixture(t)
	s.state.AgentMessages = []AgentMessage{{IncidentID: "delete", Host: "old", At: time.Now()}}
	plan, err := s.PreviewPrune(o)
	if err != nil || plan.hasTargets() {
		t.Fatal(err, plan)
	}
	s.state.RegisteredNodes = []RegisteredNode{{Host: "old"}}
	if len(s.RemovedNodeArchiveCandidates()) != 1 {
		t.Fatal("registered node listed")
	}
	if _, err = s.PreviewPrune(o); err == nil {
		t.Fatal("registered node accepted")
	}
}

func TestPruneRelativeStoreAndLinkedArchive(t *testing.T) {
	s, o := pruneFixture(t)
	writePruneArchive(t, s, "events-old.json.gz", s.state.Events)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(cwd, s.path)
	if err == nil {
		prev := s.path
		s.path = rel
		p, err := s.PreviewPrune(o)
		if err != nil || len(p.Files) != 1 {
			t.Fatal(err, p.Files)
		}
		s.path = prev
	}
	target := s.path + ".event-archives"
	s.path = filepath.Join(filepath.Dir(s.path), "link")
	if err := os.Symlink(target, s.path+".event-archives"); err != nil {
		t.Skip(err)
	}
	if _, err = s.pruneFilePath("events/events-old.json.gz"); err == nil {
		t.Fatal("linked archive accepted")
	}
}
