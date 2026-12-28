package main

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"kiki-incident-ai/internal/core"
)

// Observability bundles are fixed templates. A user's question never becomes shell code.
func registerObservabilityRoutes(mux *http.ServeMux, store *core.Store, root string, credentials ...*sshCredentialStore) *observabilityExecutor {
	executor := newObservabilityExecutor(store, root)
	if len(credentials) > 0 {
		executor.credentials = credentials[0]
	}
	executor.register(mux)
	executor.monitoring = registerMonitoringLive(mux, store, executor.credentials, root, nil)
	executor.monitoring.executor = executor
	mux.HandleFunc("POST /api/observability/plan", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) != 1 {
			http.Error(w, "administrator token required", http.StatusForbidden)
			return
		}
		var req struct {
			Question string `json:"question"`
			Host     string `json:"host"`
			Stack    string `json:"stack"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			http.Error(w, "invalid request", 400)
			return
		}
		if len(req.Question) > 1000 {
			http.Error(w, "question too long", 400)
			return
		}
		if req.Stack == "auto" {
			q := strings.ToLower(req.Question)
			hasLog := strings.Contains(q, "로그") || strings.Contains(q, "log") || strings.Contains(q, "journal")
			hasMetric := strings.Contains(q, "cpu") || strings.Contains(q, "메모리") || strings.Contains(q, "memory") || strings.Contains(q, "디스크") || strings.Contains(q, "disk") || strings.Contains(q, "가용")
			req.Stack = "prometheus"
			if hasLog {
				req.Stack = "loki"
				if hasMetric {
					req.Stack = "both"
				}
			}
		}
		if req.Stack != "prometheus" && req.Stack != "loki" && req.Stack != "both" {
			http.Error(w, "select prometheus, loki, or both", 400)
			return
		}
		var node *core.NodeStatus
		for _, item := range store.Nodes() {
			if item.Registered && item.Host == req.Host {
				copy := item
				node = &copy
				break
			}
		}
		if node == nil || node.Address == "" {
			http.Error(w, "select a registered node with an address", 400)
			return
		}
		question := strings.ToLower(req.Question)
		metric, key, unit := "CPU", "cpu_percent", "%"
		switch {
		case strings.Contains(question, "메모리") || strings.Contains(question, "memory"):
			metric, key = "메모리", "memory_percent"
		case strings.Contains(question, "디스크") || strings.Contains(question, "disk"):
			metric, key = "디스크", "disk_percent"
		case strings.Contains(question, "연결") || strings.Contains(question, "가용") || strings.Contains(question, "up"):
			metric, key, unit = "연결", "up", ""
		}
		threshold, duration, service, expr := monitoringIntent(req.Question, key)
		// Registered addresses have already passed RegisterNode validation. Reject YAML-sensitive characters again.
		address := node.Address
		if strings.ContainsAny(address, " \t\r\n\"'{}[],:#&*!|><%@`\\") {
			http.Error(w, "unsupported node address", 400)
			return
		}
		files := observabilityFiles(req.Stack, node.Host, metric, expr, duration)
		logQuery := `{job="journal"}`
		if service != "" {
			logQuery = `{job="journal",unit=` + yamlString(service) + `}`
		}
		logQuery += ` |~ "(?i)error|failed|critical"`
		intent := fmt.Sprintf("%s · 임계값 %.0f%% · 지속 %s", metric, threshold, duration)
		if service != "" {
			intent += " · 로그 " + service
		}
		files["monitoring.json"] = string(mustJSON(map[string]any{"schema_version": 2, "host": node.Host, "stack": req.Stack, "metric": key, "threshold": threshold, "duration": duration, "promql": expr, "logql": logQuery, "service": service}))
		files["apply.py"] = managedMonitoringApply
		// The manifest is for review; executable configuration files are already included in the approved bundle.
		credential := sshCredential{}
		if executor.credentials != nil {
			credential = executor.credentials.get(node.Host)
		}
		script := obsShellScript(address, files, credential)
		playbook := observabilityPlaybook(files)
		inventory := fmt.Sprintf("[observability]\ntarget ansible_host=%s ansible_port=%d", address, credential.port())
		if credential.User != "" {
			inventory += " ansible_user=" + credential.User
		}
		inventory += "\n"
		fingerprint := executor.put(observabilityBundle{Host: node.Host, Address: address, Stack: req.Stack, Files: files, Script: script, Playbook: playbook, Inventory: inventory, SSHPort: credential.port()})
		respond(w, 200, map[string]any{"threshold": threshold, "duration": duration, "service": service, "promql": expr, "logql": logQuery, "intent": intent, "host": node.Host, "address": address, "stack": req.Stack, "metric": metric, "metric_key": key, "unit": unit, "source": "자연어 규칙 기반 구성", "files": files, "script": script, "playbook": playbook, "tofu": obsTofuConfig(node.Host, req.Stack), "inventory": inventory, "fingerprint": fingerprint, "notes": []string{"node_exporter와 Alloy는 선택한 스택과 함께 대상 노드에 배포됩니다.", "Prometheus·Loki API는 localhost에만 바인딩합니다.", "설치 전에 대상 노드의 CPU·메모리·디스크와 Podman 접근 권한을 확인하세요.", "지원 범위: CPU·메모리·디스크·가용성, % 임계값, 분·초 지속 시간, service 로그 조회. 기본 임계값 90%, 지속 5분입니다.", "Prometheus 규칙은 pending/firing 상태를 생성합니다. 외부 알림 전송에는 Alertmanager 설정이 별도로 필요합니다."}})
	})
	return executor
}

func observabilityFiles(stack, host, metric, expr, duration string) map[string]string {
	prom := stack == "prometheus" || stack == "both"
	loki := stack == "loki" || stack == "both"
	services := []string{}
	if prom {
		services = append(services, `  prometheus:
    image: docker.io/prom/prometheus:v3.5.0
    network_mode: host
    volumes:
      - ./prometheus.yml:/etc/prometheus/prometheus.yml:ro,Z
      - ./alerts.yml:/etc/prometheus/alerts.yml:ro,Z
      - prometheus-data:/prometheus:Z
    command: ["--config.file=/etc/prometheus/prometheus.yml", "--web.listen-address=127.0.0.1:9090"]
    restart: unless-stopped
  node-exporter:
    image: docker.io/prom/node-exporter:v1.9.1
    network_mode: host
    pid: host
    volumes:
      - /:/host:ro,rslave
    command: ["--path.rootfs=/host", "--web.listen-address=127.0.0.1:9100"]
    restart: unless-stopped`)
	}
	if loki {
		services = append(services, `  loki:
    image: docker.io/grafana/loki:3.7.0
    network_mode: host
    volumes:
      - ./loki.yml:/etc/loki/local-config.yaml:ro,Z
      - loki-data:/loki:Z
    command: ["-config.file=/etc/loki/local-config.yaml"]
    restart: unless-stopped
  alloy:
    image: docker.io/grafana/alloy:latest
    network_mode: host
    user: "0:0"
    volumes:
      - ./alloy.alloy:/etc/alloy/config.alloy:ro,Z
      - /var/log/journal:/var/log/journal:ro
      - /run/log/journal:/run/log/journal:ro
      - /etc/machine-id:/etc/machine-id:ro
      - alloy-data:/var/lib/alloy:Z
    command: ["run", "--storage.path=/var/lib/alloy", "/etc/alloy/config.alloy"]
    restart: unless-stopped`)
	}
	compose := "services:\n" + strings.Join(services, "\n") + "\nvolumes:\n"
	if prom {
		compose += "  prometheus-data: {}\n"
	}
	if loki {
		compose += "  loki-data: {}\n"
		compose += "  alloy-data: {}\n"
	}
	files := map[string]string{"compose.yml": compose}
	if prom {
		files["prometheus.yml"] = "global:\n  scrape_interval: 30s\nscrape_configs:\n  - job_name: node\n    static_configs:\n      - targets: ['127.0.0.1:9100']\n"
	}
	if prom {
		files["prometheus.yml"] += "rule_files:\n  - /etc/prometheus/alerts.yml\n"
		files["alerts.yml"] = fmt.Sprintf("groups:\n  - name: kiki-node\n    rules:\n      - alert: KikiNodeThreshold\n        expr: %s\n        for: %s\n        labels:\n          severity: warning\n          kiki_host: %s\n        annotations:\n          summary: %s\n", yamlString(expr), duration, yamlString(host), yamlString(metric+" 감시 임계값 초과"))
	}
	if loki {
		files["loki.yml"] = `auth_enabled: false
server:
  http_listen_address: 127.0.0.1
  http_listen_port: 3100
common:
  path_prefix: /loki
  storage:
    filesystem:
      chunks_directory: /loki/chunks
      rules_directory: /loki/rules
  replication_factor: 1
  ring:
    kvstore:
      store: inmemory
schema_config:
  configs:
    - from: 2024-04-01
      store: tsdb
      object_store: filesystem
      schema: v13
      index:
        prefix: index_
        period: 24h
`
		files["alloy.alloy"] = `loki.write "local" {
  endpoint {
    url = "http://127.0.0.1:3100/loki/api/v1/push"
  }
}

loki.source.journal "local" {
  max_age = "5m"
  forward_to = [loki.write.local.receiver]
  labels = { job = "journal" }
  relabel_rules = loki.relabel.journal.rules
}
loki.relabel "journal" {
  forward_to = []
  rule {
    source_labels = ["__journal__systemd_unit"]
    target_label = "unit"
  }
  rule {
    source_labels = ["unit"]
    regex = "session-[0-9]+[.]scope"
    target_label = "unit"
    replacement = "session.scope"
  }
  rule {
    source_labels = ["unit"]
    regex = "run-u[0-9]+[.]service"
    target_label = "unit"
    replacement = "run-transient.service"
  }
}
`
	}
	return files
}
