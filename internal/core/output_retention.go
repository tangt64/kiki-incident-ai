package core

import "time"

const expiredRunOutput = "[보관 기간 만료 · 성공 출력 정리됨]"

// Only successful output from verified, resolved incidents expires. Evidence,
// approvals, failed output, knowledge, run metadata and unverified work survive.
func (s *Store) RetainRunOutput(cutoff time.Time, apply bool) (int, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := make(map[int][]RunbookRun)
	previousTasks := make(map[int][]RunbookRun)
	eligible := map[string]bool{}
	count := 0
	var bytes int64
	for i := range s.state.Incidents {
		incident := &s.state.Incidents[i]
		if incident.Status != "resolved" || incident.VerifiedAt == nil || !incident.VerifiedAt.Before(cutoff) {
			continue
		}
		eligible[incident.ID] = true
		for j, run := range incident.RunbookRuns {
			if run.ExitCode != 0 || !run.At.Before(cutoff) || len(run.Output) <= len(expiredRunOutput) || run.Output == expiredRunOutput {
				continue
			}
			count++
			bytes += int64(len(run.Output) - len(expiredRunOutput))
			if apply {
				if _, ok := previous[i]; !ok {
					previous[i] = append([]RunbookRun(nil), incident.RunbookRuns...)
				}
				incident.RunbookRuns[j].Output = expiredRunOutput
			}
		}
	}
	for i := range s.state.GeneratedTasks {
		task := &s.state.GeneratedTasks[i]
		if !eligible[task.IncidentID] {
			continue
		}
		for j, run := range task.Runs {
			if run.ExitCode != 0 || !run.At.Before(cutoff) || len(run.Output) <= len(expiredRunOutput) || run.Output == expiredRunOutput {
				continue
			}
			count++
			bytes += int64(len(run.Output) - len(expiredRunOutput))
			if apply {
				if _, ok := previousTasks[i]; !ok {
					previousTasks[i] = append([]RunbookRun(nil), task.Runs...)
				}
				task.Runs[j].Output = expiredRunOutput
			}
		}
	}
	if apply && count > 0 {
		if err := s.save(); err != nil {
			for i, runs := range previous {
				s.state.Incidents[i].RunbookRuns = runs
			}
			for i, runs := range previousTasks {
				s.state.GeneratedTasks[i].Runs = runs
			}
			return 0, 0, err
		}
	}
	return count, bytes, nil
}
