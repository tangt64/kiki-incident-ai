package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"kiki-incident-ai/internal/core"
)

type cloudDiagnosticScope struct {
	Namespace  string `json:"namespace"`
	Deployment string `json:"deployment"`
	VM         string `json:"vm"`
	IncidentID string `json:"incident_id"`
}

type cloudDiagnosticRow struct {
	Layer    string    `json:"layer"`
	Resource string    `json:"resource"`
	Detail   string    `json:"detail"`
	Time     time.Time `json:"time,omitempty"`
	key      string
}

type cloudDiagnostics struct {
	Provider string               `json:"provider"`
	Scope    string               `json:"scope"`
	At       time.Time            `json:"at"`
	Rows     []cloudDiagnosticRow `json:"rows"`
	Warnings []string             `json:"warnings,omitempty"`
}

var namespaceName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var deploymentName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
var cloudVMID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,79}$`)

func cloudDiagnosticText(v string) string {
	return previewText(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, v), 180)
}

func cloudKubeGet(ctx context.Context, c cloudCluster, client *http.Client, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.Endpoint, "/")+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out)
}

func (c cloudCluster) diagnoseKube(ctx context.Context, client *http.Client, scope cloudDiagnosticScope, d *cloudDiagnostics) {
	d.Scope = scope.Namespace
	query := url.Values{"fieldSelector": {"involvedObject.kind=Pod,type=Warning"}, "limit": {"50"}}
	for page := 0; page < 3; page++ {
		var events struct {
			Metadata struct{ Continue string }
			Items    []struct {
				Metadata struct {
					UID, ResourceVersion string
					CreationTimestamp    time.Time
				}
				InvolvedObject           struct{ Kind, Name string }
				Type, Reason             string
				EventTime, LastTimestamp time.Time
				Series                   struct{ LastObservedTime time.Time }
			}
		}
		path := "/api/v1/namespaces/" + scope.Namespace + "/events?" + query.Encode()
		if err := cloudKubeGet(ctx, c, client, path, &events); err != nil {
			d.Warnings = append(d.Warnings, "Pod 이벤트 조회 실패 · namespace의 events 목록 권한과 API 연결을 확인하세요")
			break
		}
		for _, e := range events.Items {
			if e.InvolvedObject.Kind != "Pod" || e.Type != "Warning" {
				continue
			}
			at := e.EventTime
			if !e.LastTimestamp.IsZero() {
				at = e.LastTimestamp
			}
			if e.Series.LastObservedTime.After(at) {
				at = e.Series.LastObservedTime
			}
			if at.IsZero() {
				at = e.Metadata.CreationTimestamp
			}
			d.Rows = append(d.Rows, cloudDiagnosticRow{"Pod 이벤트", cloudDiagnosticText(e.InvolvedObject.Name), cloudDiagnosticText(e.Reason), at, e.Metadata.UID + "/" + at.UTC().Format(time.RFC3339Nano)})
		}
		if events.Metadata.Continue == "" {
			break
		}
		if page == 2 {
			d.Warnings = append(d.Warnings, "Pod 이벤트가 많아 3페이지까지 확인했습니다")
			break
		}
		query.Set("continue", events.Metadata.Continue)
	}
	sort.SliceStable(d.Rows, func(i, j int) bool { return d.Rows[i].Time.After(d.Rows[j].Time) })
	if scope.Deployment == "" {
		return
	}
	d.Scope += "/" + scope.Deployment
	var deploy struct {
		Metadata struct {
			Generation           int64
			UID, ResourceVersion string
		}
		Spec   struct{ Replicas *int }
		Status struct {
			ObservedGeneration                                          int64
			Replicas, UpdatedReplicas, ReadyReplicas, AvailableReplicas int
			Conditions                                                  []struct{ Type, Status, Reason string }
		}
	}
	path := "/apis/apps/v1/namespaces/" + scope.Namespace + "/deployments/" + scope.Deployment
	if err := cloudKubeGet(ctx, c, client, path, &deploy); err != nil {
		d.Warnings = append(d.Warnings, "Deployment 조회 실패 · 이름과 deployments 조회 권한을 확인하세요")
		return
	}
	desired := 1
	if deploy.Spec.Replicas != nil {
		desired = *deploy.Spec.Replicas
	}
	detail := fmt.Sprintf("희망 %d · 갱신 %d · 준비 %d · 가용 %d", desired, deploy.Status.UpdatedReplicas, deploy.Status.ReadyReplicas, deploy.Status.AvailableReplicas)
	if deploy.Status.ObservedGeneration < deploy.Metadata.Generation {
		detail += " · 최신 구성의 상태 반영 대기"
	}
	for _, condition := range deploy.Status.Conditions {
		if condition.Type == "Progressing" || condition.Type == "Available" || condition.Type == "ReplicaFailure" {
			detail += " · " + condition.Type + "=" + cloudDiagnosticText(condition.Status+"/"+condition.Reason)
		}
	}
	d.Rows = append([]cloudDiagnosticRow{{"Deployment", scope.Deployment, detail, d.At, deploy.Metadata.UID + "/" + deploy.Metadata.ResourceVersion}}, d.Rows...)
}

func (c cloudCluster) diagnoseCompute(ctx context.Context, client *http.Client, scope cloudDiagnosticScope, d *cloudDiagnostics) error {
	base, token, err := c.computeSession(ctx, client)
	if err != nil {
		return err
	}
	var payload struct {
		Server struct {
			ID, Name, Status, Updated string
			Host                      string `json:"OS-EXT-SRV-ATTR:host"`
			VMState                   string `json:"OS-EXT-STS:vm_state"`
			TaskState                 string `json:"OS-EXT-STS:task_state"`
			PowerState                *int   `json:"OS-EXT-STS:power_state"`
		}
	}
	if _, err := cloudJSON(ctx, client, "GET", base+"/servers/"+scope.VM, token, nil, &payload); err != nil {
		return fmt.Errorf("VM 상태 조회: %w", err)
	}
	server := payload.Server
	if server.ID != scope.VM || server.Status == "" {
		return errors.New("응답에서 요청한 VM의 상태를 확인하지 못했습니다")
	}
	d.Scope = scope.VM
	detail := "상태 " + cloudDiagnosticText(server.Status)
	if server.VMState != "" {
		detail += " · VM " + cloudDiagnosticText(server.VMState)
	}
	if server.TaskState != "" {
		detail += " · 작업 " + cloudDiagnosticText(server.TaskState)
	}
	if server.PowerState != nil {
		detail += fmt.Sprintf(" · 전원 상태 코드 %d", *server.PowerState)
	}
	if at, err := time.Parse(time.RFC3339, server.Updated); err == nil {
		detail += " · 상태 갱신 " + at.UTC().Format(time.RFC3339)
	}
	d.Rows = append(d.Rows, cloudDiagnosticRow{"VM", cloudDiagnosticText(server.Name), detail, d.At, server.ID + "/" + server.Updated})
	if server.Host == "" {
		d.Warnings = append(d.Warnings, "현재 프로젝트 권한으로 VM의 컴퓨트 호스트를 확인할 수 없습니다")
		return nil
	}
	var services struct {
		Services []struct{ Host, Binary, State, Status string }
	}
	query := url.Values{"host": {server.Host}, "binary": {"nova-compute"}}
	_, err = cloudJSON(ctx, client, "GET", base+"/os-services?"+query.Encode(), token, nil, &services)
	if err == nil {
		for _, item := range services.Services {
			if item.Host == server.Host && item.Binary == "nova-compute" {
				d.Rows = append(d.Rows, cloudDiagnosticRow{"Compute 서비스", cloudDiagnosticText(item.Host), "상태 " + cloudDiagnosticText(item.State) + " · 스케줄링 " + cloudDiagnosticText(item.Status), d.At, item.Host + "/" + item.Binary})
			}
		}
	}
	if len(d.Rows) == 1 {
		d.Warnings = append(d.Warnings, "컴퓨트 서비스 상태 미확인 · API 권한과 호스트 상태를 확인하세요")
	}
	return nil
}

func (r *clusterRegistry) diagnosticCluster(id string) (cloudCluster, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.items {
		if c.ID == id {
			return c, true
		}
	}
	return cloudCluster{}, false
}

func (r *clusterRegistry) registerDiagnostics(mux *http.ServeMux, store *core.Store) {
	for _, method := range []string{"GET", "POST"} {
		mux.HandleFunc(method+" /api/clusters/{id}/diagnostics", func(w http.ResponseWriter, req *http.Request) {
			c, ok := r.diagnosticCluster(req.PathValue("id"))
			if !ok {
				http.NotFound(w, req)
				return
			}
			query := req.URL.Query()
			scope := cloudDiagnosticScope{Namespace: query.Get("namespace"), Deployment: query.Get("deployment"), VM: query.Get("vm")}
			if req.Method == "POST" && !decode(w, req, &scope) {
				return
			}
			if c.Provider == "kubernetes" && (!namespaceName.MatchString(scope.Namespace) || scope.Deployment != "" && !deploymentName.MatchString(scope.Deployment)) ||
				c.Provider == "openstack" && !cloudVMID.MatchString(scope.VM) {
				http.Error(w, "유효한 namespace·Deployment 이름 또는 VM ID가 필요합니다", 400)
				return
			}
			client, err := cloudClient(c)
			if err != nil {
				http.Error(w, "클러스터 연결 설정을 확인하세요", 409)
				return
			}
			defer client.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(req.Context(), 20*time.Second)
			defer cancel()
			d := cloudDiagnostics{Provider: c.Provider, At: time.Now().UTC(), Rows: []cloudDiagnosticRow{}}
			if c.Provider == "kubernetes" {
				c.diagnoseKube(ctx, client, scope, &d)
			} else if err = c.diagnoseCompute(ctx, client, scope, &d); err != nil {
				http.Error(w, "VM 진단을 완료하지 못했습니다. 연결·권한·VM ID를 확인하세요.", 502)
				return
			}
			if req.Method == "GET" {
				respond(w, 200, d)
				return
			}
			if len(d.Rows) == 0 {
				http.Error(w, "확인된 관측 근거가 없습니다. 진단 범위와 권한을 확인하세요.", 409)
				return
			}
			source := "cluster-" + c.Provider
			evidenceID := func(layer, resource, detail, identity string) string {
				value, _ := json.Marshal([]string{c.ID, d.Scope, layer, resource, detail, identity})
				return fmt.Sprintf("cluster-%x", sha256.Sum256(value))
			}
			evidence := make([]core.Evidence, 0, min(len(d.Rows), 40)+len(d.Warnings))
			if len(d.Rows) > 40 {
				d.Warnings = append(d.Warnings, "Incident에는 관측값을 40건까지 연결했습니다")
			}
			for _, warning := range d.Warnings {
				evidence = append(evidence, core.Evidence{EventID: evidenceID("warning", "", warning, ""), Time: d.At, Source: source, Message: warning})
			}
			// Keep the selected Deployment or VM near the end. The compact
			// Incident and the model context both use the last evidence rows.
			for i := min(len(d.Rows), 40) - 1; i >= 0; i-- {
				row := d.Rows[i]
				at := row.Time
				if at.IsZero() {
					at = d.At
				}
				evidence = append(evidence, core.Evidence{EventID: evidenceID(row.Layer, row.Resource, row.Detail, row.key), Time: at, Source: source,
					Message: fmt.Sprintf("%s 범위 %s · %s %s · %s", cloudDiagnosticText(c.Name), d.Scope, row.Layer, row.Resource, row.Detail)})
			}
			incident, err := store.RecordClusterEvidence(scope.IncidentID, c.Provider, c.ID, d.Scope, "클러스터 진단: "+cloudDiagnosticText(c.Name)+" · "+d.Scope, evidence, d.At)
			if err != nil {
				museumError(w, err)
				return
			}
			respond(w, 200, map[string]any{"diagnostics": d, "incident_id": incident.ID})
		})
	}
}
