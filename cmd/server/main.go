package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kiki-incident-ai/internal/agent"
	"kiki-incident-ai/internal/collector"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/investigator"
)

func main() {
	token := os.Getenv("INCIDENT_API_TOKEN")
	if token == "" {
		log.Fatal("INCIDENT_API_TOKEN must be configured")
	}
	path := os.Getenv("INCIDENT_DATA")
	if path == "" {
		path = "data/incidents.json"
	}
	s, err := core.Open(path)
	if err != nil {
		log.Fatal(err)
	}
	if os.Getenv("INCIDENT_REGISTER_LOCAL_NODE") != "false" {
		host := os.Getenv("INCIDENT_LOCAL_NODE_HOST")
		if host == "" {
			host, _ = os.Hostname()
		}
		if host != "" {
			if _, err := s.RegisterNode(host, ""); err != nil && err.Error() != "node is already registered" {
				log.Printf("local node registration: %v", err)
			}
		}
	}
	addr := os.Getenv("INCIDENT_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8088"
	}
	certFile, keyFile, err := tlsConfig(addr, os.Getenv("INCIDENT_TLS_CERT_FILE"), os.Getenv("INCIDENT_TLS_KEY_FILE"), os.Getenv("CREDENTIALS_DIRECTORY"))
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	targetPath := os.Getenv("INCIDENT_GATEWAYD_TARGETS_FILE")
	if targetPath == "" {
		targetPath = "data/gatewayd-targets.json"
	}
	targets := &collector.TargetRegistry{Path: targetPath, LegacyURL: os.Getenv("INCIDENT_GATEWAYD_URL")}
	monitor := &agent.Manager{Store: s, Prometheus: prometheusClient(os.Getenv("INCIDENT_PROMETHEUS_URL")), Model: os.Getenv("INCIDENT_LLM_MODEL"), Interval: agentInterval("INCIDENT_AGENT_INTERVAL", time.Minute), AIInterval: agentInterval("INCIDENT_AGENT_AI_INTERVAL", 5*time.Minute)}
	if endpoint := os.Getenv("INCIDENT_LLM_URL"); endpoint != "" {
		monitor.Analyze = func(ctx context.Context, incident core.Incident) (string, error) {
			related := []core.Incident{}
			for _, item := range s.List() {
				if item.Host == incident.Host && item.Status == "resolved" {
					related = append(related, item)
					if len(related) >= 5 {
						break
					}
				}
			}
			return (investigator.Client{Endpoint: endpoint, Model: os.Getenv("INCIDENT_LLM_MODEL"), APIKey: os.Getenv("INCIDENT_LLM_API_KEY")}).Diagnose(ctx, incident, related)
		}
	}
	mux.HandleFunc("GET /api/incidents", func(w http.ResponseWriter, r *http.Request) { respond(w, http.StatusOK, s.List()) })
	mux.HandleFunc("GET /api/nodes", func(w http.ResponseWriter, r *http.Request) { respond(w, http.StatusOK, s.Nodes()) })
	mux.HandleFunc("POST /api/nodes", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Host    string `json:"host"`
			Address string `json:"address"`
		}
		if !decode(w, r, &input) {
			return
		}
		node, err := s.RegisterNode(input.Host, input.Address)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		respond(w, http.StatusCreated, node)
	})
	mux.HandleFunc("GET /api/monitoring/nodes", func(w http.ResponseWriter, r *http.Request) {
		endpoint := os.Getenv("INCIDENT_PROMETHEUS_URL")
		if endpoint == "" {
			respond(w, 200, map[string]any{"configured": false, "metrics": []collector.NodeMetrics{}})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		metrics, err := prometheusClient(endpoint).Snapshot(ctx)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		respond(w, 200, map[string]any{"configured": true, "metrics": metrics})
	})
	mux.HandleFunc("POST /api/nodes/{host}/inspect", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		inspection, err := monitor.InspectNode(ctx, r.PathValue("host"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		respond(w, 200, inspection)
	})
	mux.HandleFunc("GET /api/agent/status", func(w http.ResponseWriter, r *http.Request) { respond(w, 200, monitor.Status()) })
	mux.HandleFunc("GET /api/inspections", func(w http.ResponseWriter, r *http.Request) {
		respond(w, 200, s.Inspections(r.URL.Query().Get("host"), 20))
	})
	mux.HandleFunc("POST /api/ask", func(w http.ResponseWriter, r *http.Request) {
		endpoint := os.Getenv("INCIDENT_LLM_URL")
		if endpoint == "" {
			http.Error(w, "Local LLM이 설정되지 않았습니다", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			Question string                     `json:"question"`
			History  []investigator.ChatMessage `json:"history"`
		}
		if !decode(w, r, &input) {
			return
		}
		if len([]rune(strings.TrimSpace(input.Question))) == 0 || len([]rune(input.Question)) > 2000 || len(input.History) > 6 {
			http.Error(w, "질문은 1~2000자, 대화 기록은 최대 6개까지 가능합니다", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		evidence := askContext(s, input.Question)
		answer, err := (investigator.Client{Endpoint: endpoint, Model: os.Getenv("INCIDENT_LLM_MODEL"), APIKey: os.Getenv("INCIDENT_LLM_API_KEY")}).Ask(ctx, input.Question, evidence, input.History)
		if err != nil {
			log.Printf("LLM question failed: %v", err)
			http.Error(w, "Local LLM 답변을 가져오지 못했습니다: "+err.Error(), http.StatusBadGateway)
			return
		}
		respond(w, 200, map[string]any{"answer": answer, "model": os.Getenv("INCIDENT_LLM_MODEL"), "as_of": time.Now().UTC()})
	})
	mux.HandleFunc("POST /api/agent/run", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
		defer cancel()
		if err := monitor.RunOnce(ctx, "manual"); err != nil {
			if errors.Is(err, agent.ErrBusy) {
				http.Error(w, err.Error(), http.StatusConflict)
			} else {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
			return
		}
		respond(w, 200, monitor.Status())
	})
	mux.HandleFunc("GET /api/incidents/{id}", func(w http.ResponseWriter, r *http.Request) {
		v, ok := s.Get(r.PathValue("id"))
		if !ok {
			http.Error(w, "incident not found", 404)
			return
		}
		respond(w, 200, v)
	})
	mux.HandleFunc("POST /api/collect", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 10<<20)
		host := r.URL.Query().Get("host")
		source := r.URL.Query().Get("source")
		if source == "" {
			source = "upload"
		}
		n, err := s.Ingest(r.Body, source, host, 10000)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		created, err := s.Correlate()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		respond(w, 200, map[string]int{"events": n, "incidents_created": created})
	})
	mux.HandleFunc("POST /api/demo/fault", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Host string `json:"host"`
		}
		if !decode(w, r, &input) {
			return
		}
		registered := false
		for _, node := range s.Nodes() {
			if node.Host == input.Host && node.Registered {
				registered = true
				break
			}
		}
		if !registered {
			http.Error(w, "검증 대상은 등록된 노드여야 합니다", http.StatusBadRequest)
			return
		}
		n, created, err := createDemoFaults(s, []string{input.Host})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		respond(w, http.StatusCreated, map[string]any{"host": "demo-" + input.Host, "events": n, "incidents_created": created})
	})
	mux.HandleFunc("POST /api/demo/fault/all", func(w http.ResponseWriter, r *http.Request) {
		hosts := []string{}
		for _, node := range s.Nodes() {
			if node.Registered && node.Address != "" && !strings.HasPrefix(node.Host, "demo-") {
				hosts = append(hosts, node.Host)
			}
		}
		if len(hosts) == 0 {
			http.Error(w, "주소가 등록된 검증 대상 노드가 없습니다", http.StatusBadRequest)
			return
		}
		n, created, err := createDemoFaults(s, hosts)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		respond(w, http.StatusCreated, map[string]any{"hosts": hosts, "nodes": len(hosts), "events": n, "incidents_created": created})
	})
	mux.HandleFunc("GET /api/collectors/gatewayd", func(w http.ResponseWriter, r *http.Request) {
		list, err := targets.List()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		respond(w, 200, map[string]any{"configured": len(list) > 0, "targets": list})
	})
	mux.HandleFunc("POST /api/collectors/gatewayd", func(w http.ResponseWriter, r *http.Request) {
		var input collector.TargetInput
		if !decode(w, r, &input) {
			return
		}
		target, err := targets.Add(input)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		respond(w, http.StatusCreated, target)
	})
	mux.HandleFunc("POST /api/collect/gatewayd", func(w http.ResponseWriter, r *http.Request) {
		list, err := targets.List()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if len(list) == 0 {
			http.Error(w, "gatewayd is not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			TargetID string `json:"target_id"`
			Unit     string `json:"unit"`
			Limit    int    `json:"limit"`
		}
		if !decode(w, r, &input) {
			return
		}
		if input.TargetID == "" && len(list) == 1 {
			input.TargetID = list[0].ID
		}
		var target *collector.Target
		for i := range list {
			if list[i].ID == input.TargetID {
				target = &list[i]
				break
			}
		}
		if target == nil {
			http.Error(w, "select a configured gatewayd target", http.StatusBadRequest)
			return
		}
		if input.Limit == 0 {
			input.Limit = 500
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		body, source, err := (collector.Gatewayd{AllowRemoteHTTP: target.AllowHTTP}).Fetch(ctx, target.URL, input.Unit, input.Limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		n, err := s.Ingest(bytes.NewReader(body), source, target.Host, input.Limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		created, err := s.Correlate()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		respond(w, 200, map[string]any{"target_id": target.ID, "events": n, "incidents_created": created})
	})
	mux.HandleFunc("POST /api/incidents/{id}/diagnose", func(w http.ResponseWriter, r *http.Request) {
		v, err := s.Diagnose(r.PathValue("id"))
		if err != nil {
			fail(w, err)
			return
		}
		if endpoint := os.Getenv("INCIDENT_LLM_URL"); endpoint != "" {
			related, _ := s.Retrieve(v.ID)
			ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
			defer cancel()
			if diagnosis, llmErr := (investigator.Client{Endpoint: endpoint, Model: os.Getenv("INCIDENT_LLM_MODEL"), APIKey: os.Getenv("INCIDENT_LLM_API_KEY")}).Diagnose(ctx, v, related); llmErr == nil {
				v, err = s.SetDiagnosis(v.ID, diagnosis)
				if err != nil {
					fail(w, err)
					return
				}
			} else {
				log.Printf("LLM diagnosis unavailable: %v", llmErr)
			}
		}
		respond(w, 200, v)
	})
	mux.HandleFunc("GET /api/incidents/{id}/retrieve", func(w http.ResponseWriter, r *http.Request) {
		v, err := s.Retrieve(r.PathValue("id"))
		if err != nil {
			fail(w, err)
			return
		}
		respond(w, 200, v)
	})
	mux.HandleFunc("POST /api/incidents/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Engineer string `json:"engineer"`
		}
		if !decode(w, r, &req) {
			return
		}
		if err := s.Approve(r.PathValue("id"), req.Engineer); err != nil {
			fail(w, err)
			return
		}
		respond(w, 200, map[string]string{"status": "approved"})
	})
	mux.HandleFunc("POST /api/incidents/{id}/demo-recover", func(w http.ResponseWriter, r *http.Request) {
		v, err := s.RecoverDemo(r.PathValue("id"))
		if err != nil {
			fail(w, err)
			return
		}
		respond(w, 200, v)
	})
	mux.HandleFunc("POST /api/incidents/{id}/feedback", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Engineer   string `json:"engineer"`
			Resolution string `json:"resolution"`
			Verified   bool   `json:"verified"`
		}
		if !decode(w, r, &req) {
			return
		}
		if err := s.Learn(r.PathValue("id"), req.Engineer, req.Resolution, req.Verified); err != nil {
			fail(w, err)
			return
		}
		respond(w, 200, map[string]string{"status": "saved"})
	})
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) { respond(w, 200, map[string]string{"status": "ok"}) })
	mux.Handle("/", http.FileServer(http.Dir("web")))
	server := &http.Server{Addr: addr, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if len(r.URL.Path) >= 5 && r.URL.Path[:5] == "/api/" {
			w.Header().Set("Cache-Control", "no-store")
			given := r.Header.Get("X-Incident-Token")
			if subtle.ConstantTimeCompare([]byte(given), []byte(token)) != 1 {
				http.Error(w, "valid X-Incident-Token required", http.StatusUnauthorized)
				return
			}
		}
		mux.ServeHTTP(w, r)
	}), ReadHeaderTimeout: 5 * time.Second}
	monitor.Start(context.Background())
	if certFile != "" {
		log.Printf("incident-ai listening on https://%s", addr)
		log.Fatal(server.ListenAndServeTLS(certFile, keyFile))
	}
	log.Printf("incident-ai listening on http://%s", addr)
	log.Fatal(server.ListenAndServe())
}

func tlsConfig(addr, certFile, keyFile, credentialsDir string) (string, string, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", "", fmt.Errorf("invalid INCIDENT_ADDR: %w", err)
	}
	if certFile != "" && keyFile == "" && credentialsDir != "" {
		keyFile = filepath.Join(credentialsDir, "tls.key")
	}
	if certFile == "" && keyFile == "" {
		if !loopbackHost(host) {
			return "", "", errors.New("non-loopback INCIDENT_ADDR requires TLS certificate and key")
		}
		return "", "", nil
	}
	if certFile == "" || keyFile == "" {
		return "", "", errors.New("both INCIDENT_TLS_CERT_FILE and TLS key are required")
	}
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		return "", "", fmt.Errorf("invalid TLS certificate or key: %w", err)
	}
	return certFile, keyFile, nil
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func prometheusClient(endpoint string) collector.Prometheus {
	return collector.Prometheus{Endpoint: endpoint, Job: os.Getenv("INCIDENT_PROMETHEUS_JOB"), BearerToken: os.Getenv("INCIDENT_PROMETHEUS_TOKEN")}
}

func agentInterval(name string, fallback time.Duration) time.Duration {
	text := os.Getenv(name)
	if text == "" {
		return fallback
	}
	v, err := time.ParseDuration(text)
	if err != nil || v < 10*time.Second || v > 24*time.Hour {
		log.Fatalf("invalid %s: use a duration between 10s and 24h", name)
	}
	return v
}

func createDemoFaults(s *core.Store, hosts []string) (int, int, error) {
	var journal bytes.Buffer
	for _, host := range hosts {
		entry, err := json.Marshal(map[string]string{
			"_HOSTNAME":            "demo-" + host,
			"UNIT":                 "incident-demo-fault.service",
			"PRIORITY":             "3",
			"__REALTIME_TIMESTAMP": fmt.Sprint(time.Now().UTC().UnixMicro()),
			"MESSAGE":              "incident-demo-fault.service: 검증용 모의 장애가 발생했습니다 (실제 VM 변경 없음)",
		})
		if err != nil {
			return 0, 0, err
		}
		journal.Write(entry)
		journal.WriteByte('\n')
	}
	n, err := s.Ingest(&journal, "demo", "", len(hosts))
	if err != nil {
		return 0, 0, err
	}
	created, err := s.Correlate()
	return n, created, err
}

func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, err error) {
	if errors.Is(err, os.ErrNotExist) {
		http.Error(w, "incident not found", 404)
		return
	}
	http.Error(w, err.Error(), 400)
}
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		http.Error(w, fmt.Sprintf("invalid JSON: %v", err), 400)
		return false
	}
	return true
}
