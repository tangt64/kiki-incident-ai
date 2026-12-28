package core

import (
	"encoding/json"
	"os"
	"testing"
)

func TestUserHistoryFixture(t *testing.T) {
	path := os.Getenv("INCIDENT_USER_FIXTURE")
	if path == "" {
		t.Skip()
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var es []Evidence
	if err = json.Unmarshal(b, &es); err != nil {
		t.Fatal(err)
	}
	i := Incident{NodeID: "n", Host: "www.terminal-lab.kr", Unit: labManager, Key: "www.terminal-lab.kr|" + labManager, LastSeen: es[len(es)-1].Time, Evidence: es}
	rows, h, err := userBreakdown(i, es)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, r := range rows {
		total += r.Count
		if followDomain(r.Domain) || r.Domain == "perf" {
			child := i
			child.Unit = ""
			child.Key = userKey(i, r.Domain)
			child.UserSignalSource = h.Source
			child.LastSeen = r.Last
			_, q, err := userBreakdown(child, h.Groups[r.Kind])
			if err != nil || q == nil || q.Follow == nil {
				t.Fatalf("missing child probe %s %v", r.Domain, err)
			}
			data, err := json.Marshal(q)
			if err != nil || len(data) > 12000 {
				t.Fatalf("probe size %s %d", r.Domain, len(data))
			}
			t.Log("probe", r.Domain, len(data))
		}
		if r.Domain == "perf" || r.Domain == "unavailable" {
			child := i
			child.Unit = ""
			child.Key = userKey(i, r.Domain)
			child.UserSignalSource = h.Source
			child.LastSeen = r.Last
			split, request, failure := userBreakdown(child, h.Groups[r.Kind])
			if failure != nil || request == nil {
				t.Fatal(r.Domain, failure)
			}
			if r.Domain == "perf" {
				if len(request.AppIDs) != len(split) {
					t.Fatal("app count")
				}
				for _, part := range split {
					t.Log("app", part.Kind, part.Count)
				}
			} else {
				frame := append([]Evidence(nil), h.Groups[r.Kind]...)
				if request.SessionApp == "" {
					t.Fatal("missing frame")
				}
				frame[5].Message = "path: '/api/other',"
				if validationSessionFrame(frame, h.Source) != "" {
					t.Fatal("other endpoint")
				}
			}
		}
		if !knownManagerSignal(r.Kind) && r.Domain == "" {
			for j, e := range h.Groups[r.Kind] {
				if j < 12 {
					t.Errorf("%s %.92s", e.Process, e.Message)
				}
			}
		}
		t.Log(r.Kind, r.Count)
	}
	if total != len(es) {
		t.Fatal(total)
	}
	data, _ := json.Marshal(h)
	t.Log("bytes", len(data))
}
