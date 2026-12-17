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
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"kiki-incident-ai/internal/agent"
	"kiki-incident-ai/internal/analysis"
	"kiki-incident-ai/internal/collector"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/investigator"
)

func main() {
	appCtx, stopApp := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopApp()

	token := os.Getenv("INCIDENT_API_TOKEN")
	if token == "" {
		log.Fatal("INCIDENT_API_TOKEN must be configured")
	}
	path := os.Getenv("INCIDENT_DATA")
	if path == "" {
		path = "data/incidents.json"
	}
	tokenPath := os.Getenv("INCIDENT_TOKENS_FILE")
	if tokenPath == "" {
		tokenPath = path + ".tokens.json"
	}
	tokens, err := openTokenRegistry(tokenPath)
	if err != nil {
		log.Fatal(err)
	}
	userPath := os.Getenv("INCIDENT_USERS_FILE")
	if userPath == "" {
		userPath = path + ".users.json"
	}
	users, err := openUsers(userPath)
	if err != nil {
		log.Fatal(err)
	}
	llmPath := os.Getenv("INCIDENT_LLM_SETTINGS_FILE")
	if llmPath == "" {
		llmPath = path + ".llm.json"
	}
	llm, err := openLLMSettings(llmPath)
	if err != nil {
		log.Fatal(err)
	}
	automationPath := os.Getenv("INCIDENT_AUTOMATION_SETTINGS_FILE")
	if automationPath == "" {
		automationPath = path + ".automation.json"
	}
	automation, err := openAutomationSettings(automationPath)
	if err != nil {
		log.Fatal(err)
	}
	s, err := core.Open(path)
	if err != nil {
		log.Fatal(err)
	}
	if err := s.CompactEvidence(); err != nil {
		log.Fatalf("evidence archive migration: %v", err)
	}
	if err := s.ApplyEventRetention(); err != nil {
		log.Printf("event archive retention: %v", err)
	}
	if err := s.RecoverTaskActivity(); err != nil {
		log.Fatalf("task activity recovery: %v", err)
	}
	if os.Getenv("INCIDENT_REGISTER_LOCAL_NODE") != "false" {
		host := os.Getenv("INCIDENT_LOCAL_NODE_HOST")
		if host == "" {
			host, _ = os.Hostname()
		}
		if host != "" && !s.IsNodeRemoved(host) {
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
	users.register(mux)
	clusters, err := openClusters(path + ".clusters.json")
	if err != nil {
		log.Fatal(err)
	}
	clusters.register(mux)
	clusters.run(appCtx)
	sshPath := os.Getenv("INCIDENT_SSH_CREDENTIALS_FILE")
	if sshPath == "" {
		sshPath = path + ".ssh-credentials.json"
	}
	sshCredentials, err := openSSHCredentials(sshPath)
	if err != nil {
		log.Fatal(err)
	}
	patchController, err := openSecurityPatching(path, s, func(host string) int { return sshCredentials.get(host).port() })
	if err != nil {
		log.Fatal("security worker configuration: ", err)
	}
	defer patchController.Close()
	patchController.Register(mux)
	registerSecurityInspections(mux, s, patchController)
	sshCredentials.register(mux, token, s)
	registerSSHConsole(mux, s, sshCredentials)
	installer := newNodeInstaller(s, sshCredentials, path+".node-installations.json")
	installer.register(mux, token)
	registerNodeRegistration(mux, s, sshCredentials, installer, token)
	registerNodeReadiness(mux, s, sshCredentials, token)
	registerTokenRoutes(mux, token, tokens)
	registerHistoryPolicy(mux, s, token)
	registerKnowledge(mux, s)
	vectorKnowledge, err := openVectorKnowledge(appCtx, s)
	if err != nil {
		log.Fatal("knowledge vector configuration unavailable: ", err)
	}
	registerVectorKnowledge(mux, vectorKnowledge)
	registerKnowledgeAdmin(mux, s, vectorKnowledge)
	agentDefinitions, err := openAgentRegistry(path + ".agents.json")
	if err != nil {
		log.Fatal(err)
	}
	runbooks := newRunbookService(s)
	storage, err := openStorage(path, s)
	if err != nil {
		log.Fatal(err)
	}
	storage.credentials = sshCredentials
	storage.register(mux, token)
	registerHistoryPrune(mux, s, token)
	runbooks.storage = storage
	installer.storage = storage
	runbooks.automation = automation
	runbooks.registerExtendedIncidents(mux)
	activities := &agentActivityRegistry{store: s, credentials: sshCredentials}
	storage.activities = activities
	agentDefinitions.activities = activities
	agentDefinitions.register(mux, token, runbooks.agentRuntime, llm)
	installer.agentRuntime = runbooks.agentRuntime
	observabilityExecutor := registerObservabilityRoutes(mux, s, token, sshCredentials)
	observabilityExecutor.storage = storage
	observabilityExecutor.agentRuntime = runbooks.agentRuntime
	observabilityExecutor.monitoring.activities = activities
	runbooks.credentials = sshCredentials
	operations, err := openOperations(path+".operations.json", runbooks)
	if err != nil {
		log.Fatal(err)
	}
	runbooks.operations = operations
	operations.register(mux)
	runbooks.taskDiagnose = func(ctx context.Context, next, previous core.Incident) (string, error) {
		config := llm.get()
		if config.URL == "" {
			return "", errors.New("Local LLM 미설정")
		}
		return (investigator.Client{Endpoint: config.URL, Model: config.Model, APIKey: llm.key()}).Diagnose(ctx, next, []core.Incident{previous})
	}
	runbooks.register(mux)
	runbooks.registerRemediation(mux, token)
	runbooks.registerExecutionEngines(mux, token)
	runbooks.registerGeneratedTasks(mux, token)
	runbooks.registerRecoveryDraft(mux, token, llm)
	registerLiveDemoVerification(mux, s, sshCredentials, token)
	registerChaosDemo(mux, runbooks, activities, token)
	daybreak, err := openDaybreak(path+".daybreak.json", s, sshCredentials, activities)
	if err != nil {
		log.Fatal(err)
	}
	activities.security = daybreak
	daybreak.register(mux)
	targetPath := os.Getenv("INCIDENT_GATEWAYD_TARGETS_FILE")
	if targetPath == "" {
		targetPath = "data/gatewayd-targets.json"
	}
	targets := &collector.TargetRegistry{Path: targetPath, LegacyURL: os.Getenv("INCIDENT_GATEWAYD_URL")}
	registerNodeJournalRoute(mux, s, targets)
	registerSettingsRoutes(mux, token, llm, automation, runbooks.execution, func() map[string]any {
		list, _ := targets.List()
		return map[string]any{"address": addr, "nodes": len(s.Nodes()), "gateway_targets": len(list), "prometheus_configured": os.Getenv("INCIDENT_PROMETHEUS_URL") != "", "data_file": path}
	})
	monitor := &agent.Manager{Store: s, Prometheus: prometheusClient(os.Getenv("INCIDENT_PROMETHEUS_URL")), Model: llm.get().Model, AnalyzeConfigured: func() bool { return llm.get().URL != "" }, ModelName: func() string { return llm.get().Model }, Interval: agentInterval("INCIDENT_AGENT_INTERVAL", time.Minute), AIInterval: agentInterval("INCIDENT_AGENT_AI_INTERVAL", 5*time.Minute)}
	serviceObservations := &serviceObserver{store: s, credentials: sshCredentials}
	serviceRecovery := newServiceRecovery(serviceObservations, automation, os.Getenv("INCIDENT_SERVICE_RECOVERY_ENABLED") == "true")
	serviceObservations.recovery = serviceRecovery
	registerServiceRecovery(mux, serviceRecovery)
	adminMail, err := openAdminMail(path, s)
	if err != nil {
		log.Fatal("administrator mail configuration unavailable: ", err)
	}
	adminMail.register(mux)
	if adminMail.enabled {
		serviceRecovery.noticeGate = adminMail.readyForApproval
	}
	monitor.ObserveNode = func(ctx context.Context, node core.NodeStatus) agent.NodeObservation {
		finishActivity := activities.begin("observer", "evidence", "노드 수집 근거·서비스 상태 점검", activities.targets([]string{node.Host}))
		observation := observabilityExecutor.monitoring.observe(ctx, node)
		services := serviceObservations.nodeEvidence(node.Host)
		observation.ServiceState = services.ServiceState
		observation.Evidence = append(observation.Evidence, services.Evidence...)
		var err error
		if len(observation.Errors) > 0 {
			err = errors.New("partial observation failure")
		}
		finishActivity(err)
		return observation
	}
	analysisQueue, err := analysis.New(appCtx, s, analysis.Options{Capacity: analysisSetting("INCIDENT_ANALYSIS_CAPACITY", 64, 256), Workers: analysisSetting("INCIDENT_ANALYSIS_WORKERS", 1, 8)})
	if err != nil {
		log.Fatal(err)
	}
	defer analysisQueue.Close()
	monitor.AnalysisQueue = analysisQueue
	monitor.AnalyzerSnapshot = func() agent.Analyzer {
		config := llm.get()
		client := investigator.Client{Endpoint: config.URL, Model: config.Model, APIKey: llm.key()}
		return agent.Analyzer{Model: config.Model, Version: discussionVersion(config), Analyze: func(ctx context.Context, incident core.Incident) (string, error) {
			finish := activities.begin("observer", "analysis", "노드 근거의 비동기 Local LLM 진단", activities.targets([]string{incident.Host}))
			related := []core.Incident{}
			for _, item := range s.List() {
				if item.Host == incident.Host && item.Status == "resolved" && core.RAGKnowledgeIndex(item) >= 0 {
					related = append(related, item)
					if len(related) >= 5 {
						break
					}
				}
			}
			ctx, release, err := llm.acquire(ctx, "investigator", false)
			if err != nil {
				finish(err)
				return "", err
			}
			defer release()
			llm.countAttempt("node")
			answer, err := client.Diagnose(ctx, incident, related)
			finish(err)
			return answer, err
		}}
	}
	registerServiceProfiles(mux, s, analysisQueue, serviceObservations)
	registerServiceGoalPlans(mux, serviceRecovery, analysisQueue, llm)
	universalRuntime, err := newUniversalRuntime(path+".universal.json", serviceObservations, clusters, automation, llm)
	if err != nil {
		log.Fatal("universal controller state unavailable: ", err)
	}
	registerUniversal(mux, universalRuntime, appCtx)
	universalRuntime.knowledge = vectorKnowledge
	conversation := &conversationCoordinator{discussionInterval: monitor.AIInterval, analysisQueue: analysisQueue, activities: activities, agents: agentDefinitions, store: s, runbooks: runbooks, automation: automation, llm: llm}
	conversation.monitorStatus = func() any {
		status := monitor.Status()
		return agentModelStatus{status, llm.modelHealth(status)}
	}
	registerAgentFeed(mux, s, conversation.monitorStatus, conversation)
	conversation.autopilot = &autopilotRuntime{}
	agentDefinitions.workStatus = conversation.nodeWork
	registerAutopilot(mux, token, s, automation, conversation.autopilot, activities, runbooks.execution, conversation)
	monitor.AfterRun = conversation.round
	registerAgentQuestionRoute(mux, s, llm, activities)
	automationCode, err := openAutomationCode(path+".automation-code.json", s, llm)
	if err != nil {
		log.Fatal("automation code initialization: ", err)
	}
	automationCode.register(mux)
	museum, err := openMuseum(path+".museum.json", s, sshCredentials, automationCode)
	if err != nil {
		log.Fatal("museum initialization: ", err)
	}
	museum.ctx = appCtx
	museum.automation = automation
	museum.runbooks, museum.llm = runbooks, llm
	museum.register(mux)
	museum.registerIncidentRoutes(mux)
	conversation.sweep = &recoverySweep{ctx: appCtx, vector: vectorKnowledge, museum: museum, code: automationCode, cache: map[string]cachedAdvice{}}
	conversation.registerSweep(mux, token)
	daybreak.registerInventoryRuns(mux, museum, appCtx)
	clusters.registerDiagnostics(mux, s)
	go museum.maintainHistory(appCtx)
	registerIncidentList(mux, s)
	registerIncidentReferenceRoute(mux, s)
	mux.HandleFunc("GET /api/nodes", func(w http.ResponseWriter, r *http.Request) { respond(w, http.StatusOK, s.Nodes()) })
	mux.HandleFunc("POST /api/nodes", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Host    string         `json:"host"`
			Address string         `json:"address"`
			Install bool           `json:"install"`
			SSH     *sshCredential `json:"ssh,omitempty"`
		}
		if !decode(w, r, &input) {
			return
		}
		if input.Install || input.SSH != nil {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(token)) != 1 {
				http.Error(w, "administrator token required", 403)
				return
			}
			if input.Address == "" {
				http.Error(w, "자동 설치에는 노드 주소가 필요합니다", 400)
				return
			}
			if input.SSH != nil && (!sshUserPattern.MatchString(input.SSH.User) || input.SSH.Port < 0 || input.SSH.Port > 65535 || len(input.SSH.Password) > 1024 || len(input.SSH.SudoPassword) > 1024 || strings.ContainsAny(input.SSH.SudoPassword, "\r\n")) {
				http.Error(w, "SSH 계정·포트 형식을 확인하세요", 400)
				return
			}
		}
		node, err := s.RegisterNode(input.Host, input.Address)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if input.SSH != nil {
			if err := sshCredentials.save(node.Host, *input.SSH); err != nil {
				respond(w, 201, map[string]any{"node": node, "installation_error": err.Error()})
				return
			}
		}
		if input.Install {
			job, err := installer.start(node.Host)
			if err != nil {
				respond(w, 201, map[string]any{"node": node, "installation_error": err.Error()})
				return
			}
			respond(w, 201, map[string]any{"node": node, "installation": job})
			return
		}
		respond(w, http.StatusCreated, node)
	})
	registerNodeRemoval(mux, s, sshCredentials, installer, targets, runbooks, observabilityExecutor, token)
	registerNodeAddress(mux, s, installer, targets, token)
	mux.HandleFunc("GET /api/monitoring/nodes", func(w http.ResponseWriter, r *http.Request) {
		endpoint := os.Getenv("INCIDENT_PROMETHEUS_URL")
		if endpoint == "" {
			metrics := []collector.NodeMetrics{}
			for _, node := range s.Nodes() {
				checks := s.Inspections(node.Host, 1)
				if len(checks) == 0 || time.Since(checks[0].At) > 3*time.Minute {
					continue
				}
				v := checks[0].Metrics
				entry := collector.NodeMetrics{Instance: node.Address + ":9100"}
				if node.Address == "" {
					entry.Instance = node.Host
				}
				if value, ok := v["up"]; ok {
					entry.Up = &value
				}
				if value, ok := v["cpu_percent"]; ok {
					entry.CPUPercent = &value
				}
				if value, ok := v["memory_percent"]; ok {
					entry.MemoryPercent = &value
				}
				if value, ok := v["disk_percent"]; ok {
					entry.DiskPercent = &value
				}
				if len(v) > 0 {
					metrics = append(metrics, entry)
				}
			}
			respond(w, 200, map[string]any{"configured": false, "prometheus_configured": false, "available": len(metrics) > 0, "source": "node-ssh", "metrics": metrics})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		metrics, err := prometheusClient(endpoint).Snapshot(ctx)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		respond(w, 200, map[string]any{"configured": true, "prometheus_configured": true, "available": len(metrics) > 0, "source": "prometheus", "metrics": metrics})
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
	go llm.monitorHealth(appCtx)
	mux.HandleFunc("GET /api/agent/status", func(w http.ResponseWriter, r *http.Request) {
		respond(w, 200, conversation.monitorStatus())
	})
	mux.HandleFunc("GET /api/agent/messages", func(w http.ResponseWriter, r *http.Request) { respond(w, 200, s.RecentAgentMessages(60)) })
	mux.HandleFunc("GET /api/inspections", func(w http.ResponseWriter, r *http.Request) {
		respond(w, 200, s.Inspections(r.URL.Query().Get("host"), 20))
	})
	mux.HandleFunc("GET /api/watch/nodes", func(w http.ResponseWriter, r *http.Request) { respond(w, 200, s.WatchSummaries()) })
	mux.HandleFunc("POST /api/ask", func(w http.ResponseWriter, r *http.Request) {
		config := llm.get()
		if config.URL == "" {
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
		if answer, ok := simpleConversationReply(input.Question, "", ""); ok {
			respond(w, 200, map[string]any{"answer": answer, "model": "conversation", "as_of": time.Now().UTC()})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		evidence := askContext(s, input.Question) + daybreak.evidence(input.Question)
		answer, err := (investigator.Client{Endpoint: config.URL, Model: config.Model, APIKey: llm.key()}).Ask(ctx, input.Question, evidence, input.History)
		llm.recordInference(config, err)
		if err != nil {
			log.Printf("LLM question failed: %v", err)
			http.Error(w, "Local LLM 답변을 가져오지 못했습니다: "+err.Error(), http.StatusBadGateway)
			return
		}
		respond(w, 200, map[string]any{"answer": answer, "model": config.Model, "as_of": time.Now().UTC()})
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
	mux.HandleFunc("GET /api/incidents/{id}/evidence", func(w http.ResponseWriter, r *http.Request) {
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit == 0 {
			limit = 100
		}
		items, total, err := s.EvidencePage(r.PathValue("id"), offset, limit)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		respond(w, 200, map[string]any{"items": items, "total": total, "offset": offset, "limit": limit})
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
			Host     string `json:"host"`
			Scenario string `json:"scenario"`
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
		if input.Scenario == "" {
			input.Scenario = "normal"
		}
		if input.Scenario == "runbook-live" {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(token)) != 1 {
				http.Error(w, "administrator token required", http.StatusForbidden)
				return
			}
			incident, err := createLiveDemoFault(r.Context(), s, sshCredentials, input.Host, nil)
			if err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			respond(w, http.StatusCreated, map[string]any{"host": input.Host, "scenario": input.Scenario, "events": 1, "incidents_created": 1, "incident_id": incident.ID})
			return
		}
		n, created, err := createDemoScenarioFaults(s, []string{input.Host}, input.Scenario)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		respond(w, http.StatusCreated, map[string]any{"host": "demo-" + input.Host, "scenario": input.Scenario, "events": n, "incidents_created": created})
	})
	mux.HandleFunc("POST /api/demo/fault/all", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Scenario string `json:"scenario"`
		}
		if r.ContentLength != 0 && !decode(w, r, &input) {
			return
		}
		if input.Scenario == "" {
			input.Scenario = "normal"
		}
		if input.Scenario == "runbook-live" {
			http.Error(w, "실제 시험 장애는 노드를 하나씩 선택해 생성하세요", http.StatusBadRequest)
			return
		}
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
		n, created, err := createDemoScenarioFaults(s, hosts, input.Scenario)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		respond(w, http.StatusCreated, map[string]any{"hosts": hosts, "nodes": len(hosts), "scenario": input.Scenario, "events": n, "incidents_created": created})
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
		n, err := s.IngestGateway(bytes.NewReader(body), source, target.Host, input.Limit)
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
		id := r.PathValue("id")
		if _, exists := s.Get(id); !exists {
			http.Error(w, "incident not found", 404)
			return
		}
		release, ok := lockDiagnosis(id)
		if !ok {
			http.Error(w, "이 장애의 분석이 진행 중입니다", 409)
			return
		}
		defer release()
		if current, ok := s.Get(id); ok && analysisFresh(current) {
			respond(w, 200, current)
			return
		}
		v, err := s.Diagnose(id)
		if err != nil {
			fail(w, err)
			return
		}
		if _, err = s.SetKnowledgeReferences(v.ID, nil); err != nil {
			fail(w, err)
			return
		}
		if config := llm.get(); config.URL != "" {
			related, _ := s.Retrieve(v.ID)
			ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
			defer cancel()
			diagnosis, llmErr := (investigator.Client{Endpoint: config.URL, Model: config.Model, APIKey: llm.key()}).Diagnose(ctx, v, related)
			llm.recordInference(config, llmErr)
			if llmErr == nil {
				v, err = s.SetDiagnosis(v.ID, diagnosis)
				if err != nil {
					fail(w, err)
					return
				}
				v, err = s.SetKnowledgeReferences(v.ID, core.KnowledgeReferences(v, related))
				if err != nil {
					fail(w, err)
					return
				}
			} else {
				log.Printf("LLM diagnosis unavailable: %v", llmErr)
			}
		}
		v, err = s.SetResponseDecision(v.ID, runbooks.assessResponse(r.Context(), v))
		if err != nil {
			fail(w, err)
			return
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
			Engineer           string `json:"engineer"`
			Resolution         string `json:"resolution"`
			Verified           bool   `json:"verified"`
			ManualConfirmation bool   `json:"manual_confirmation"`
		}
		if !decode(w, r, &req) {
			return
		}
		if req.Verified {
			v, ok := s.Get(r.PathValue("id"))
			if !ok {
				http.Error(w, "incident not found", 404)
				return
			}
			if v.VerifiedAt == nil && !req.ManualConfirmation {
				http.Error(w, "복구 검증을 완료하거나 현장 검증 확인을 체크하세요. 과정만 기록하려면 처리 과정 저장을 사용하세요", 409)
				return
			}
		}
		if err := s.Learn(r.PathValue("id"), req.Engineer, req.Resolution, req.Verified); err != nil {
			fail(w, err)
			return
		}
		respond(w, 200, map[string]string{"status": "saved"})
	})
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) { respond(w, 200, map[string]string{"status": "ok", "version": "v1.0.0-beta.2"}) })
	mux.Handle("/", http.FileServer(http.Dir("web")))
	server := &http.Server{Addr: addr, Handler: compressAPI(apiAccess(token, tokens, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		mux.ServeHTTP(w, r)
	}), users)), ReadHeaderTimeout: 5 * time.Second}
	installer.startCollection(appCtx)
	adminMail.start(appCtx)
	storage.start(appCtx)
	serviceObservations.start(appCtx, agentInterval("INCIDENT_SERVICE_INTERVAL", time.Minute))
	serviceRecovery.engine.Start(appCtx, agentInterval("INCIDENT_SERVICE_RECOVERY_INTERVAL", time.Minute))
	universalRuntime.start(appCtx)
	monitor.Start(appCtx)
	go func() {
		<-appCtx.Done()
		analysisQueue.Close()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	var serveErr error
	if certFile != "" {
		log.Printf("incident-ai listening on https://%s", addr)
		serveErr = server.ListenAndServeTLS(certFile, keyFile)
	} else {
		log.Printf("incident-ai listening on http://%s", addr)
		serveErr = server.ListenAndServe()
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		stopApp()
		analysisQueue.Close()
		log.Fatal(serveErr)
	}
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
	return createDemoScenarioFaults(s, hosts, "legacy")
}

func createDemoScenarioFaults(s *core.Store, hosts []string, scenario string) (int, int, error) {
	unit, priority, message := "", "", ""
	switch scenario {
	case "legacy":
		unit, priority, message = "incident-demo-fault.service", "3", "검증용 모의 장애가 발생했습니다 (실제 VM 변경 없음)"
	case "normal":
		unit, priority, message = "incident-demo-normal.service", "4", "검증용 일반 장애: 서비스 응답 지연이 감지되었습니다 (실제 VM 변경 없음)"
	case "critical":
		unit, priority, message = "incident-demo-critical.service", "2", "검증용 심각 장애: 메모리 고갈로 주요 요청 처리가 중단되었습니다 (실제 VM 변경 없음)"
	case "runbook":
		unit, priority, message = "incident-demo-runbook.service", "3", "incident-demo-runbook.service: failed; 복구 런북 생성 검증용 모의 장애 (실제 VM 변경 없음)"
	default:
		return 0, 0, fmt.Errorf("일반 장애, 심각한 장애, 런북 생성 중 하나를 선택하세요")
	}
	var journal bytes.Buffer
	for _, host := range hosts {
		entry, err := json.Marshal(map[string]string{
			"_HOSTNAME":            "demo-" + host,
			"UNIT":                 unit,
			"PRIORITY":             priority,
			"__REALTIME_TIMESTAMP": fmt.Sprint(time.Now().UTC().UnixMicro()),
			"MESSAGE":              message,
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

// Invalid queue sizing is an operator configuration error, never unbounded work.
func analysisSetting(name string, fallback, maximum int) int {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > maximum {
		log.Fatalf("%s must be 1..%d", name, maximum)
	}
	return value
}
