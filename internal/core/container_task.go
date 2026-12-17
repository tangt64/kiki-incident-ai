package core

import (
	"regexp"
	"strings"
	"time"
)

var containerUID = regexp.MustCompile(`^[a-f0-9]{64}$`)
var taskStart = regexp.MustCompile(`^\[([a-zA-Z0-9._-]{1,60})\] [^\r\n]{1,120} failed \{$`)

// Keep the original evidence and link a separate open task to the full container ID.
func (s *Store) separateTaskFailures() int {
	added := 0
	for n := range s.state.Incidents {
		i := &s.state.Incidents[n]
		if i.Status == "resolved" || i.Demo || !userManager.MatchString(i.Unit) || UserChild(*i) != "" || i.Key != i.Host+"|"+i.Unit {
			continue
		}
		for j := 0; j+4 <= len(i.Evidence); j++ {
			block := i.Evidence[j : j+4]
			first := block[0]
			if i.TaskRefs[first.EventID] != "" || !containerUID.MatchString(first.Container) || !strings.HasPrefix(first.Source, "ssh-journal:") {
				continue
			}
			tag := taskStart.FindStringSubmatch(strings.TrimSpace(first.Message))
			if len(tag) != 2 || !strings.HasPrefix(strings.TrimSpace(block[1].Message), "projectName: '") || !strings.HasPrefix(strings.TrimSpace(block[2].Message), "message: '") || strings.TrimSpace(block[3].Message) != "}" {
				continue
			}
			valid := true
			for _, v := range block {
				if v.EventID == "" || v.Container != first.Container || v.Process != "conmon" || v.Source != first.Source || v.Severity != "error" || v.Time.Before(first.Time) || v.Time.Sub(first.Time) > time.Second {
					valid = false
				}
			}
			if !valid {
				continue
			}
			key := i.Host + "|container-task|" + first.Container + "|" + tag[1]
			idx := -1
			for z, t := range s.state.Incidents {
				if t.Key == key && t.NodeID == i.NodeID && t.Status != "resolved" {
					idx = z
					break
				}
			}
			if idx < 0 {
				idx = len(s.state.Incidents)
				s.state.Incidents = append(s.state.Incidents, Incident{ID: newID("inc-"), NodeID: i.NodeID, Host: i.Host, Key: key, Status: "open", FirstSeen: first.Time, Title: "컨테이너 작업 실패 · " + tag[1] + " · " + first.Container[:12] + " · " + i.Host})
				i = &s.state.Incidents[n]
				added++
			}
			child := &s.state.Incidents[idx]
			child.Evidence = append(child.Evidence, block...)
			if block[3].Time.After(child.LastSeen) {
				child.LastSeen = block[3].Time
			}
			refs := map[string]string{}
			for k, v := range i.TaskRefs {
				refs[k] = v
			}
			i.TaskRefs = refs
			for _, v := range block {
				i.TaskRefs[v.EventID] = child.ID
			}
			j += 3
		}
	}
	return added
}
func IsContainerTask(i Incident) bool {
	return i.Unit == "" && strings.HasPrefix(i.Key, i.Host+"|container-task|")
}
