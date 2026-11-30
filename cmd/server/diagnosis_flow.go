package main

import (
	"kiki-incident-ai/internal/core"
	"sync"
	"time"
)

var diagnosisLocks sync.Map

func lockDiagnosis(id string) (func(), bool) {
	v, _ := diagnosisLocks.LoadOrStore(id, &sync.Mutex{})
	m := v.(*sync.Mutex)
	if !m.TryLock() {
		return nil, false
	}
	return m.Unlock, true
}
func analysisFresh(v core.Incident) bool {
	if v.AnalysisEvidenceCount != len(v.Evidence)+v.ArchivedEvidenceCount || v.AnalysisAt.IsZero() || v.Diagnosis == "" ||
		!v.AnalysisEvidenceAt.Equal(v.LastSeen) || v.AnalyzedClusterVersion != v.ClusterEvidenceVersion {
		return false
	}
	last := time.Time{}
	if len(v.RunbookRuns) > 0 {
		last = v.RunbookRuns[len(v.RunbookRuns)-1].At
	}
	return last.Equal(v.AnalysisRunAt)
}
