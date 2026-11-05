package securitypatch

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
)

var scanIdentifier = regexp.MustCompile(`^scan-[a-f0-9]{24}$`)

func (s *Service) InspectionHistory(ctx context.Context, offset, limit int) (json.RawMessage, error) {
	if offset < 0 || offset > 100000 || limit < 1 || limit > 50 {
		return nil, errors.New("invalid history page")
	}
	return s.rpc(ctx, "GET", "/v1/openscap/scans?offset="+strconv.Itoa(offset)+"&limit="+strconv.Itoa(limit), nil, false)
}

// Only fixed worker routes and registered node identifiers are exposed to the controller.
func (s *Service) InspectionTargets(ctx context.Context) (json.RawMessage, error) {
	return s.rpc(ctx, "GET", "/v1/openscap/targets", nil, false)
}
func (s *Service) StartInspection(ctx context.Context, host string) (json.RawMessage, error) {
	if s.config.ControlToken == "" {
		return nil, errors.New("scan control credential required")
	}
	return s.rpc(ctx, "POST", "/v1/openscap/scans", map[string]string{"nodeId": host}, true)
}
func (s *Service) InspectionResult(ctx context.Context, id string) (json.RawMessage, error) {
	if !scanIdentifier.MatchString(id) {
		return nil, errors.New("invalid scan ID")
	}
	return s.rpc(ctx, "GET", "/v1/openscap/scans/"+id, nil, false)
}
