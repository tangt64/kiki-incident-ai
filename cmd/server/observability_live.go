package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"math"
	"strconv"
	"sync"

	"encoding/json"
	"net/http"
	"strings"
	"time"

	"kiki-incident-ai/internal/agent"
	"kiki-incident-ai/internal/core"
)

// Only fixed, read-only localhost queries are sent over the registered node's SSH connection.
const monitoringReadScript = `import json,time,urllib.request,urllib.parse,concurrent.futures,subprocess,os,re
now=time.time()
queries={
 'cpu_percent':'100 * (1 - avg(rate(node_cpu_seconds_total{mode="idle",job="node"}[2m])))',
 'memory_percent':'100 * (1 - sum(node_memory_MemAvailable_bytes{job="node"}) / sum(node_memory_MemTotal_bytes{job="node"}))',
 'disk_percent':'max(100 * (1 - node_filesystem_avail_bytes{job="node",fstype!~"tmpfs|overlay|squashfs",mountpoint="/"} / node_filesystem_size_bytes{job="node",fstype!~"tmpfs|overlay|squashfs",mountpoint="/"}))',
 'up':'min(up{job="node"})'
}
jobs={k:('http://127.0.0.1:9090/api/v1/query',{'query':q}) for k,q in queries.items()}
jobs['history']=('http://127.0.0.1:9090/api/v1/query_range',{'query':queries['memory_percent'],'start':now-900,'end':now,'step':30})
jobs['rules']=('http://127.0.0.1:9090/api/v1/rules',{})
jobs['alerts']=('http://127.0.0.1:9090/api/v1/alerts',{})
jobs['last_sample']=('http://127.0.0.1:9090/api/v1/query',{'query':'max(timestamp(node_memory_MemTotal_bytes{job="node"}))'})
jobs['logs']=('http://127.0.0.1:3100/loki/api/v1/query_range',{'query':'{job="journal"}','start':str(int((now-900)*1e9)),'end':str(int(now*1e9)),'limit':30,'direction':'backward'})
def read(item):
 key,(url,params)=item
 try:
  with urllib.request.urlopen(url+'?'+urllib.parse.urlencode(params),timeout=5) as response:
   raw=response.read(1048577)
   if len(raw)>1048576: raise ValueError('response too large')
   result=json.loads(raw)
   if result.get('status')!='success': raise ValueError(result.get('error','query failed'))
   return key,{'data':result['data']}
 except Exception as error: return key,{'error':str(error)}
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
 results=dict(pool.map(read,jobs.items()))
try:
 values=results.get('cpu_percent',{}).get('data',{}).get('result',[])
 high=bool(values) and float(values[0]['value'][1])>=90
 if high:
  def process_samples():
   samples={}
   for pid in sorted(p for p in os.listdir('/proc') if p.isdigit())[:4096]:
    try:
     raw=open('/proc/'+pid+'/stat').read(4096)
     end=raw.rfind(')');fields=raw[end+2:].split()
     samples[pid]=(int(fields[11])+int(fields[12]),fields[19],raw[raw.find('(')+1:end].replace('\n',' ')[:64])
    except (OSError,ValueError,IndexError): pass
   return samples
  first=process_samples();started=time.monotonic();time.sleep(1);second=process_samples();elapsed=time.monotonic()-started
  hz=os.sysconf('SC_CLK_TCK');items=[]
  for pid,after in second.items():
   before=first.get(pid)
   if not before or before[1]!=after[1]:continue
   cpu=100*max(0,after[0]-before[0])/hz/elapsed
   if cpu<0.1:continue
   unit=''
   try:
    groups=open('/proc/'+pid+'/cgroup').read(4096)
    matches=re.findall(r'(?:^|/)([a-zA-Z0-9][a-zA-Z0-9_.@-]*\.service)(?:/|$)',groups,re.M)
    if matches:unit=matches[-1]
   except OSError:pass
   items.append({'pid':int(pid),'name':after[2],'cpu_percent':round(cpu,1),'unit':unit})
  items.sort(key=lambda p:p['cpu_percent'],reverse=True)
  results['cpu_processes']={'data':{'known':True,'sample_seconds':round(elapsed,2),'items':items[:5]}}
except Exception:results['cpu_processes']={'error':'CPU process sampling unavailable'}
try:
 status=subprocess.run(['systemctl','list-units','--type=service','--state=failed','--all','--no-legend','--no-pager','--plain'],capture_output=True,text=True,timeout=3)
 results['systemd']={'data':{'known':status.returncode==0,'failed':status.stdout.splitlines()[:20]}}
except Exception as error: results['systemd']={'error':str(error)}
try:
 with open('/opt/kiki-observability/monitoring.json') as manifest:
  results['configuration']={'data':json.loads(manifest.read(8192))}
except Exception: pass
print(json.dumps(results))
`

type monitoringClient struct {
	activities  *agentActivityRegistry
	executor    *observabilityExecutor
	store       *core.Store
	credentials *sshCredentialStore
	remote      liveDemoRemote
	mu          sync.Mutex
	cache       map[string]monitoringCache
	flights     map[string]chan struct{}
}
type monitoringCache struct {
	At      time.Time
	Sources map[string]json.RawMessage
}

func (c *monitoringClient) read(ctx context.Context, host string) (map[string]json.RawMessage, error) {
	return c.readSource(ctx, host, false)
}
func (c *monitoringClient) readSource(ctx context.Context, host string, fresh bool) (map[string]json.RawMessage, error) {
	return c.readMetric(ctx, host, fresh, "memory_percent")
}
func (c *monitoringClient) readMetric(ctx context.Context, host string, fresh bool, metric string) (map[string]json.RawMessage, error) {
	if !validMonitoringMetric(metric) {
		metric = "memory_percent"
	}
	address, credential, err := liveDemoTarget(c.store, c.credentials, host)
	if err != nil {
		return nil, err
	}
	key := fmt.Sprintf("%s|%s|%d|%x|%s", host, address, credential.port(), sha256.Sum256([]byte(credential.User+"\x00"+credential.Password+"\x00"+credential.SudoPassword)), metric)
	c.mu.Lock()
	if cached, ok := c.cache[key]; ok && !fresh && time.Since(cached.At) < 20*time.Second {
		c.mu.Unlock()
		return cached.Sources, nil
	}
	if done, ok := c.flights[key]; ok {
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-done:
			return c.readMetric(ctx, host, fresh, metric)
		}
	}
	if c.flights == nil {
		c.flights = map[string]chan struct{}{}
	}
	done := make(chan struct{})
	c.flights[key] = done
	c.mu.Unlock()
	defer func() { c.mu.Lock(); delete(c.flights, key); close(done); c.mu.Unlock() }()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	script := monitoringReadScript
	if metric != "memory_percent" {
		script = strings.Replace(script, "'query':queries['memory_percent'],'start'", "'query':queries['"+metric+"'],'start'", 1)
	}
	finishActivity := c.activities.begin("observer", "ssh", "Prometheus·Loki·systemd·자원 읽기 전용 SSH 조회", []agentTarget{{Host: host, Address: address, Port: credential.port(), Registered: true}})
	output, err := c.remote(ctx, address, credential, "python3", "-c", "'"+strings.ReplaceAll(script, "'", "'\"'\"'")+"'")
	finishActivity(err)
	if err != nil {
		return nil, fmt.Errorf("SSH 조회 실패: 등록된 접속 정보와 python3를 확인하세요")
	}
	var sources map[string]json.RawMessage
	if len(output) > 8*1024*1024 || json.Unmarshal(output, &sources) != nil {
		return nil, fmt.Errorf("모니터링 응답 해석 실패")
	}
	c.mu.Lock()
	if c.cache == nil || len(c.cache) > 100 {
		c.cache = map[string]monitoringCache{}
	}
	c.cache[key] = monitoringCache{time.Now().UTC(), sources}
	c.mu.Unlock()
	return sources, nil
}
func sourceNumber(raw json.RawMessage) (float64, bool) {
	var source struct {
		Data struct {
			Result []struct {
				Value []json.RawMessage `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &source) != nil || len(source.Data.Result) == 0 || len(source.Data.Result[0].Value) != 2 {
		return 0, false
	}
	var value string
	if json.Unmarshal(source.Data.Result[0].Value[1], &value) != nil {
		return 0, false
	}
	n, err := strconv.ParseFloat(value, 64)
	return n, err == nil && !math.IsNaN(n) && !math.IsInf(n, 0)
}
func (c *monitoringClient) observe(ctx context.Context, node core.NodeStatus) agent.NodeObservation {
	observation := agent.NodeObservation{Metrics: map[string]float64{}}
	sources, err := c.read(ctx, node.Host)
	if err != nil {
		observation.Errors = []string{err.Error()}
		return observation
	}
	now := time.Now().UTC()
	sample, fresh := sourceNumber(sources["last_sample"])
	fresh = fresh && now.Unix()-int64(sample) < 120
	for _, key := range []string{"up", "cpu_percent", "memory_percent", "disk_percent"} {
		if v, ok := sourceNumber(sources[key]); ok && (fresh || key == "up" && v == 0) {
			observation.Metrics[key] = v
			observation.Evidence = append(observation.Evidence, core.Evidence{Time: now, Source: "prometheus", Message: fmt.Sprintf("%s: %.1f", key, v)})
		}
	}
	if !fresh {
		observation.Errors = append(observation.Errors, "Prometheus 최신 샘플 미확인 또는 수집 지연")
	}
	var processes struct {
		Data struct {
			Known         bool    `json:"known"`
			SampleSeconds float64 `json:"sample_seconds"`
			Items         []struct {
				PID  int     `json:"pid"`
				Name string  `json:"name"`
				CPU  float64 `json:"cpu_percent"`
				Unit string  `json:"unit"`
			} `json:"items"`
		} `json:"data"`
	}
	if json.Unmarshal(sources["cpu_processes"], &processes) == nil && processes.Data.Known && observation.Metrics["cpu_percent"] >= 90 {
		for n, p := range processes.Data.Items {
			if n >= 5 {
				break
			}
			observation.Evidence = append(observation.Evidence, core.Evidence{Time: now, Source: "cpu-inspection", Message: fmt.Sprintf("CPU 원인 조사 · %.2f초 실측 · PID %d · %s · 코어 기준 %.1f%% · 소속 서비스 %s", processes.Data.SampleSeconds, p.PID, p.Name, p.CPU, p.Unit)})
		}
		text := "CPU 과부하 조사 완료 · 실측 상위 프로세스 기록. 소속 서비스가 비어 있으면 미확인입니다. 재시작·종료는 원인과 영향 검토 후 별도 승인 필요."
		if len(processes.Data.Items) == 0 {
			text = "CPU 과부하 조사 · 지속 실행 프로세스를 샘플에서 포착하지 못했습니다. 짧게 생성·종료되는 프로세스와 시스템 부하를 추가 확인하세요."
		}
		observation.Evidence = append(observation.Evidence, core.Evidence{Time: now, Source: "cpu-inspection", Message: text})
	}
	var systemd struct {
		Data struct {
			Known  bool     `json:"known"`
			Failed []string `json:"failed"`
		} `json:"data"`
	}
	if json.Unmarshal(sources["systemd"], &systemd) == nil {
		observation.SystemdKnown = systemd.Data.Known
		for _, line := range systemd.Data.Failed {
			observation.Evidence = append(observation.Evidence, core.Evidence{Time: now, Source: "systemd", Message: "실패한 서비스: " + line})
		}
	}
	var logs struct {
		Error string `json:"error"`
		Data  struct {
			Result []struct {
				Stream map[string]string `json:"stream"`
				Values [][]string        `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if json.Unmarshal(sources["logs"], &logs) == nil {
		if logs.Error != "" {
			observation.Errors = append(observation.Errors, "Loki 조회 실패")
		}
		var batch bytes.Buffer
		for _, stream := range logs.Data.Result {
			for _, line := range stream.Values {
				if len(line) != 2 {
					continue
				}
				ns, e := strconv.ParseInt(line[0], 10, 64)
				if e != nil {
					continue
				}
				at := time.Unix(0, ns).UTC()
				unit := stream.Stream["unit"]
				key := fmt.Sprintf("loki:%s:%x", line[0], sha256.Sum256([]byte(unit+line[1])))
				event := map[string]string{"MESSAGE": line[1], "_HOSTNAME": node.Host, "UNIT": unit, "__REALTIME_TIMESTAMP": at.Format(time.RFC3339Nano), "__CURSOR": key}
				json.NewEncoder(&batch).Encode(event)
				if now.Sub(at) < 3*time.Minute {
					observation.Evidence = append(observation.Evidence, core.Evidence{Time: at, Source: "loki", Message: line[1]})
				}
			}
		}
		if batch.Len() > 0 {
			if _, e := c.store.IngestGateway(&batch, "loki:"+node.Host, node.Host, 100); e != nil {
				observation.Errors = append(observation.Errors, "Loki 근거 저장 실패")
			} else {
				_, _ = c.store.Correlate()
			}
		}
	}
	return observation
}

func registerMonitoringLive(mux *http.ServeMux, store *core.Store, credentials *sshCredentialStore, root string, remote liveDemoRemote) *monitoringClient {
	if remote == nil {
		remote = runLiveDemoRemote
	}
	client := &monitoringClient{store: store, credentials: credentials, remote: remote, cache: map[string]monitoringCache{}}
	mux.HandleFunc("GET /api/observability/live", func(w http.ResponseWriter, r *http.Request) {
		if !canReadMonitoring(r, root) {
			http.Error(w, "administrator token required", http.StatusForbidden)
			return
		}
		host := r.URL.Query().Get("host")
		address, credential, err := liveDemoTarget(store, credentials, host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = credential
		configuration := monitoringConfiguration{Host: host, Stack: "prometheus", Metric: "memory_percent"}
		configured := false
		if client.executor != nil {
			if saved, ok := client.executor.latestMonitoringConfiguration(host); ok {
				configuration = saved
				configured = true
			}
		}
		metric := r.URL.Query().Get("metric")
		chartMetric := configuration.Metric
		if metric != "" {
			if !validMonitoringMetric(metric) {
				http.Error(w, "unsupported monitoring metric", 400)
				return
			}
			chartMetric = metric
		}
		sources, err := client.readMetric(r.Context(), host, false, chartMetric)
		if err != nil {
			http.Error(w, "실제 모니터링 조회 실패: 등록된 SSH 접속과 python3 설치를 확인하세요", http.StatusBadGateway)
			return
		}
		if !configured {
			var manifest struct{ Data monitoringConfiguration }
			if json.Unmarshal(sources["configuration"], &manifest) == nil && manifest.Data.Host == host && validMonitoringMetric(manifest.Data.Metric) && (manifest.Data.Stack == "prometheus" || manifest.Data.Stack == "loki" || manifest.Data.Stack == "both") {
				configuration = manifest.Data
				chartMetric = configuration.Metric
				if metric != "" {
					chartMetric = metric
				}
				if client.executor != nil {
					configuration.Installed = client.executor.installationRecorded(host)
				}
				configured = true
				// An old installation's manifest may request a different graph than the default query.
				sources, err = client.readMetric(r.Context(), host, false, chartMetric)
				if err != nil {
					http.Error(w, "requested graph query failed", 502)
					return
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		displayConfiguration := configuration
		displayConfiguration.Metric = chartMetric
		stages := monitoringProgress(displayConfiguration, sources, time.Now())
		if client.executor != nil {
			stages[0] = client.executor.installationStage(host)
		}
		json.NewEncoder(w).Encode(map[string]any{"host": host, "address": address, "at": time.Now().UTC(), "sources": sources, "configuration": configuration, "stages": stages, "metric": chartMetric, "dashboard_url": monitoringURL(host, chartMetric)})
	})
	return client
}
