package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"kiki-incident-ai/internal/core"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type nodeInstall struct {
	Host          string    `json:"host"`
	Address       string    `json:"address"`
	Status        string    `json:"status"`
	Message       string    `json:"message"`
	Output        string    `json:"output"`
	At            time.Time `json:"at"`
	JournalEvents int       `json:"journal_events"`
}
type nodeInstaller struct {
	storage      *storageService
	agentRuntime *executionAgentRuntime
	mu           sync.Mutex
	jobs         map[string]nodeInstall
	path         string
	store        *core.Store
	credentials  *sshCredentialStore
	run          func(context.Context, string, sshCredential, string) ([]byte, error)
}

func newNodeInstaller(store *core.Store, credentials *sshCredentialStore, path string) *nodeInstaller {
	n := &nodeInstaller{jobs: map[string]nodeInstall{}, path: path, store: store, credentials: credentials}
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &n.jobs)
	}
	for host, job := range n.jobs {
		if job.Status == "running" {
			job.Status = "interrupted"
			job.Message = "서버 재시작으로 설치가 중단되었습니다. 재시도하세요."
			n.jobs[host] = job
		}
	}
	n.run = func(ctx context.Context, address string, credential sshCredential, script string) ([]byte, error) {
		if credential.SudoPassword != "" {
			withoutPassword := credential
			withoutPassword.SudoPassword = ""
			if _, err := testSSHConnection(ctx, address, withoutPassword, "sudo", "-n", "true"); err == nil {
				credential = withoutPassword
			}
		}
		cmd := obsSSHCommand(ctx, observabilityBundle{Address: address, credential: credential}, "sudo", "-n", "bash", "-s")
		cmd.Stdin = sudoCommandInput(credential, strings.NewReader(script))
		return cmd.CombinedOutput()
	}
	return n
}
func (n *nodeInstaller) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(n.path), 0700); err != nil {
		return err
	}
	data, err := json.Marshal(n.jobs)
	if err != nil {
		return err
	}
	if err = os.WriteFile(n.path+".tmp", data, 0600); err != nil {
		return err
	}
	return os.Rename(n.path+".tmp", n.path)
}
func (n *nodeInstaller) start(host string) (nodeInstall, error) {
	if err := n.storage.guard(); err != nil {
		return nodeInstall{}, err
	}
	address, credential, err := liveDemoTarget(n.store, n.credentials, host)
	if err != nil {
		return nodeInstall{}, err
	}
	if credential.User == "" {
		return nodeInstall{}, fmt.Errorf("노드 SSH 접속 설정에서 계정·포트·인증을 저장하고 서버 키 지문을 확인하세요")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	// Node removal holds this lock; do not launch with a target validated before removal.
	if _, _, err := liveDemoTarget(n.store, n.credentials, host); err != nil {
		return nodeInstall{}, err
	}
	for _, job := range n.jobs {
		if job.Status == "running" && job.Address == address {
			return nodeInstall{}, fmt.Errorf("이 서버에서 설치가 이미 진행 중입니다")
		}
	}
	job := nodeInstall{Host: host, Address: address, Status: "running", Message: "SSH·sudo 확인 및 누락 구성요소 설치 중", At: time.Now().UTC()}
	old, exists := n.jobs[host]
	n.jobs[host] = job
	if err = n.saveLocked(); err != nil {
		if exists {
			n.jobs[host] = old
		} else {
			delete(n.jobs, host)
		}
		return nodeInstall{}, err
	}
	go n.install(job, credential)
	return job, nil
}
func (n *nodeInstaller) install(job nodeInstall, credential sshCredential) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	var finish func(error)
	var output []byte
	var err error
	release, queueErr := n.store.AcquireNodeWork(ctx, job.Host, fmt.Sprintf("%s:%d", job.Address, credential.port()), "components-install")
	if queueErr != nil {
		err = queueErr
	} else {
		defer release()
		if _, _, e := liveDemoTarget(n.store, n.credentials, job.Host); e != nil {
			err = e
		}
	}
	if err == nil {
		err = n.storage.guard()
	}
	if err == nil && n.agentRuntime != nil {
		finish, err = n.agentRuntime.beginContext(ctx, core.Incident{Host: job.Host}, job.Address, credential.port(), "shell", "install")
	}
	if err == nil {
		output, err = n.run(ctx, job.Address, credential, nodeInstallScript())
	}
	if finish != nil {
		finish(err)
	}
	if len(output) > 16000 {
		output = append(append([]byte{}, output[:6000]...), append([]byte("\n[중간 출력 생략]\n"), output[len(output)-10000:]...)...)
	}
	job.Output = limitOutput(output, err)
	job.At = time.Now().UTC()
	job.Status = "failed"
	job.Message = "설치·검증 실패. 상세 기록을 확인하고 재시도하세요."
	if err == nil {
		job.Status = "completed"
		job.Message = "gatewayd·Podman·Loki·Prometheus 설치 및 응답 확인 완료"
		data, e := runLiveDemoRemote(ctx, job.Address, credential, "sudo", "-n", "journalctl", "-n", "100", "-o", "json", "--no-pager")
		if e == nil {
			job.JournalEvents, e = n.store.IngestGateway(bytes.NewReader(data), "ssh-journal:"+job.Address, job.Host, 100)
			if e == nil {
				_, e = n.store.Correlate()
			}
		}
		if e != nil {
			job.Status = "collection_failed"
			job.Message = "설치는 완료했으나 SSH journal 수집 실패: " + limitOutput(nil, e)
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.jobs[job.Host] = job
	if e := n.saveLocked(); e != nil {
		job.Message += " · 기록 저장 실패: " + e.Error()
		n.jobs[job.Host] = job
	}
}
func (n *nodeInstaller) register(mux *http.ServeMux, root string) {
	admin := func(w http.ResponseWriter, r *http.Request) bool {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) != 1 {
			http.Error(w, "administrator token required", 403)
			return false
		}
		return true
	}
	mux.HandleFunc("POST /api/nodes/{host}/installed-journal", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		count, err := n.collect(ctx, r.PathValue("host"))
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		respond(w, 200, map[string]int{"events": count})
	})
	mux.HandleFunc("GET /api/nodes/installations", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		respond(w, 200, n.jobs)
	})
	mux.HandleFunc("POST /api/nodes/{host}/install", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		job, err := n.start(r.PathValue("host"))
		if err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		respond(w, 202, job)
	})
}

func (n *nodeInstaller) collect(ctx context.Context, host string) (int, error) {
	address, credential, err := liveDemoTarget(n.store, n.credentials, host)
	if err != nil {
		return 0, err
	}
	data, err := runLiveDemoRemote(ctx, address, credential, "sudo", "-n", "journalctl", "-n", "100", "-o", "json", "--no-pager")
	if err != nil {
		return 0, fmt.Errorf("SSH journal: %s", limitOutput(data, err))
	}
	scope, _ := validationFor(ctx, host, observabilityBundle{Address: address, credential: credential})
	n.store.SetValidation(host, address, scope)
	count, err := n.store.IngestGateway(bytes.NewReader(data), "ssh-journal:"+address, host, 100)
	if err == nil {
		_, err = n.store.Correlate()
	}
	return count, err
}
func (n *nodeInstaller) startCollection(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				n.mu.Lock()
				hosts := []string{}
				for host, job := range n.jobs {
					if job.Status == "completed" || job.Status == "collection_failed" {
						hosts = append(hosts, host)
					}
				}
				n.mu.Unlock()
				for _, host := range hosts {
					c, cancel := context.WithTimeout(ctx, 20*time.Second)
					_, err := n.collect(c, host)
					cancel()
					n.mu.Lock()
					job := n.jobs[host]
					if job.Status == "completed" || job.Status == "collection_failed" {
						if err != nil {
							job.Message = "자동 설치 완료 · 주기적 SSH 수집 실패: " + err.Error()
						} else {
							job.Status = "completed"
							job.Message = "자동 설치 완료 · 1분 주기 SSH journal 수집 정상"
						}
						n.jobs[host] = job
						_ = n.saveLocked()
					}
					n.mu.Unlock()
				}
			}
		}
	}()
}

// Fixed templates only. Existing healthy endpoints and unmanaged containers are preserved.
func nodeInstallScript() string {
	files := observabilityFiles("both", "node", "CPU", "up == 0", "5m")
	files["loki.yml"] += "\ncompactor:\n  working_directory: /loki/compactor\n  retention_enabled: true\n  delete_request_store: filesystem\nlimits_config:\n  retention_period: 168h\n"
	var s strings.Builder
	s.WriteString(`set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
command -v dnf >/dev/null || { echo '현재 자동 설치는 Rocky/RHEL 계열 dnf 서버를 지원합니다.'; exit 1; }
echo '[1/5] 필수 패키지 확인'
for pkg in curl podman systemd-journal-remote; do
 if rpm -q "$pkg" >/dev/null 2>&1; then echo "유지: $pkg"; else dnf install -y "$pkg"; fi
done
echo 'gatewayd 외부 접근 차단: Incident AI의 SSH 수집만 허용'
systemctl stop systemd-journal-gatewayd.socket systemd-journal-gatewayd.service 2>/dev/null || true
mkdir -p /etc/systemd/system/systemd-journal-gatewayd.socket.d
printf '[Socket]\nListenStream=\nListenStream=127.0.0.1:19531\n' > /etc/systemd/system/systemd-journal-gatewayd.socket.d/kiki-loopback.conf
systemctl daemon-reload
systemctl enable --now systemd-journal-gatewayd.socket
gateway_listeners="$(ss -H -lnt 'sport = :19531' | awk '{print $4}')"
[ "$gateway_listeners" = '127.0.0.1:19531' ] || { echo "gatewayd가 로컬 주소에만 바인딩되지 않았습니다: $gateway_listeners"; exit 1; }
echo '[2/5] 관리용 설정 파일 준비 (기존 파일 유지)'
mkdir -p /opt/kiki-node-bootstrap
cd /opt/kiki-node-bootstrap
`)
	names := []string{"prometheus.yml", "alerts.yml", "loki.yml", "alloy.alloy"}
	sort.Strings(names)
	for _, name := range names {
		s.WriteString(fmt.Sprintf("if [ ! -f %s ]; then printf '%%s' '%s' | base64 -d > %s; fi\n", name, base64.StdEncoding.EncodeToString([]byte(files[name])), name))
	}
	s.WriteString(`echo '[3/5] 누락 컨테이너 설치'
ready() { curl -fsS --max-time 5 "$1" >/dev/null 2>&1; }
freeport() { if ss -lntH "sport = :$1" | grep -q .; then echo "포트 $1 사용 중이나 응답 불량: 기존 서비스 확인 필요"; exit 1; fi; }
ensure() {
 name="$1"; url="$2"; port="$3"; shift 3
 if ready "$url"; then echo "기존 서비스 유지: $name"; return; fi
 if podman container exists "$name"; then
  [ "$(podman inspect --format '{{index .Config.Labels "kiki.managed"}}' "$name")" = 'node-bootstrap' ] || { echo "관리 대상이 아닌 컨테이너 $name"; exit 1; }
  podman start "$name"
 else
  freeport "$port"
  podman run -d --name "$name" --label kiki.managed=node-bootstrap --restart=unless-stopped --network host "$@"
 fi
}
ensure kiki-node-exporter http://127.0.0.1:9100/metrics 9100 --pid host -v /:/host:ro,rslave docker.io/prom/node-exporter:v1.9.1 --path.rootfs=/host --web.listen-address=127.0.0.1:9100
ensure kiki-prometheus http://127.0.0.1:9090/-/ready 9090 -v /opt/kiki-node-bootstrap/prometheus.yml:/etc/prometheus/prometheus.yml:ro,Z -v /opt/kiki-node-bootstrap/alerts.yml:/etc/prometheus/alerts.yml:ro,Z -v kiki-bootstrap-prometheus:/prometheus:Z docker.io/prom/prometheus:v3.5.0 --config.file=/etc/prometheus/prometheus.yml --web.listen-address=127.0.0.1:9090 --storage.tsdb.retention.time=7d --storage.tsdb.retention.size=1GB
ensure kiki-loki http://127.0.0.1:3100/ready 3100 -v /opt/kiki-node-bootstrap/loki.yml:/etc/loki/local-config.yaml:ro,Z -v kiki-bootstrap-loki:/loki:Z docker.io/grafana/loki:3.7.0 -config.file=/etc/loki/local-config.yaml
journal_mounts=()
for path in /var/log/journal /run/log/journal; do
 if [ -d "$path" ]; then journal_mounts+=(-v "$path:$path:ro"); fi
done
if ! systemctl is-active --quiet alloy.service; then
 if podman container exists kiki-alloy; then
  [ "$(podman inspect --format '{{index .Config.Labels "kiki.managed"}}' kiki-alloy)" = 'node-bootstrap' ] || exit 1
  podman start kiki-alloy
 elif ! podman ps --format '{{.Image}}' | grep -q 'grafana/alloy'; then
  podman run -d --name kiki-alloy --label kiki.managed=node-bootstrap --restart=unless-stopped --network host --user 0:0 --security-opt label=disable -v /opt/kiki-node-bootstrap/alloy.alloy:/etc/alloy/config.alloy:ro "${journal_mounts[@]}" -v /etc/machine-id:/etc/machine-id:ro -v kiki-bootstrap-alloy:/var/lib/alloy docker.io/grafana/alloy:latest run --server.http.listen-addr=127.0.0.1:12345 --storage.path=/var/lib/alloy /etc/alloy/config.alloy
 fi
fi
systemctl enable --now podman-restart.service
echo '[4/5] API 응답 검증'
for url in http://127.0.0.1:9090/-/ready http://127.0.0.1:3100/ready http://127.0.0.1:9100/metrics; do
 ok=0
 for i in $(seq 1 60); do if ready "$url"; then ok=1; break; fi; sleep 2; done
 [ "$ok" = 1 ] || { podman ps -a; echo "응답 실패: $url"; exit 1; }
 echo "응답 확인: $url"
done
systemctl is-active --quiet systemd-journal-gatewayd.socket || systemctl is-active --quiet systemd-journal-gatewayd.service
gateway_listeners="$(ss -H -lnt 'sport = :19531' | awk '{print $4}')"
[ "$gateway_listeners" = '127.0.0.1:19531' ] || { echo "gatewayd 외부 접근 차단 검증 실패: $gateway_listeners"; exit 1; }
curl -fsS --max-time 10 http://127.0.0.1:19531/ >/dev/null || curl -fsS --max-time 10 https://127.0.0.1:19531/ >/dev/null
if podman container exists kiki-alloy; then
 [ "$(podman inspect --format '{{.State.Running}}' kiki-alloy)" = 'true' ] || { podman logs --tail 30 kiki-alloy; exit 1; }
 curl -fsS --max-time 10 http://127.0.0.1:12345/-/ready >/dev/null
fi
echo '[5/5] 완료: API는 localhost, journal은 SSH로 수집합니다. 외부 포트는 열지 않습니다.'
`)
	return s.String()
}
