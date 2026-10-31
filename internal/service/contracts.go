// Package service defines plugin boundaries; profiles do not grant execution.
package service

import (
	"context"
	"kiki-incident-ai/internal/core"
)

type Observation = core.ServiceObservation
type Observer interface {
	Observe(context.Context, core.ServiceProfile) (Observation, error)
}
type ConfigurationCheck struct {
	Findings []core.ServiceFinding
	State    string // valid, drift, invalid, unknown
	Evidence []core.Evidence
	Limits   []string
}
type ConfigurationValidator interface {
	ValidateConfiguration(context.Context, core.ServiceProfile) (ConfigurationCheck, error)
}
type RecoveryRequest struct {
	ProfileID      string
	ProfileVersion string
	ResourceKey    string
	Action         string
	ApprovalID     string
}

// Implementations must recheck the current profile, approval and live target.
// RecoveryEngine uses RecoveryProvider sessions to enforce these boundaries.
type Executor interface {
	Execute(context.Context, RecoveryRequest) error
}
type Verifier interface {
	Verify(context.Context, core.ServiceProfile) (Observation, error)
}
