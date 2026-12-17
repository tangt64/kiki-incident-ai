package core

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

// Only a complete successful request can be classified as latency.
var slowFields = []*regexp.Regexp{
	regexp.MustCompile(`^\[perf\] slow-api \{$`),
	regexp.MustCompile(`^requestId: '[0-9a-f-]{36}',$`),
	regexp.MustCompile(`^instance: [0-9]+,$`),
	regexp.MustCompile(`^role: '[a-zA-Z0-9_-]+',$`),
	regexp.MustCompile(`^method: '(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)',$`),
	regexp.MustCompile(`^path: '/[^'\r\n]*',$`),
	regexp.MustCompile(`^status: 2[0-9]{2},$`),
	regexp.MustCompile(`^ms: [0-9]+,$`),
	regexp.MustCompile(`^dbPool: \{ initialized: (true|false), max: [0-9]+, total: [0-9]+, idle: [0-9]+, waiting: [0-9]+ \}$`),
	regexp.MustCompile(`^\}$`),
}

func IsLatency(i Incident) bool { return strings.HasSuffix(i.Key, "|http-latency") && i.Unit == "" }

var regexpAlert = regexp.MustCompile("(?i)error|fail|panic|fatal|timeout")
var routineCheckpoint = regexp.MustCompile(`^[0-9:. -]+UTC \[[0-9]+\] LOG: +checkpoint (starting: (time|wal|force)|complete: wrote [0-9]+ buffers? [^\r\n]+)$`)

func MonitorSuccess(msg string) bool {
	if routineCheckpoint.MatchString(strings.TrimSpace(msg)) && !strings.ContainsAny(strings.TrimSpace(msg), "\r\n") && !regexpAlert.MatchString(msg) {
		return true
	}
	if !strings.HasPrefix(strings.TrimSpace(msg), "{") {
		return false
	}
	var v map[string]any
	if json.Unmarshal([]byte(msg), &v) != nil || len(v) != 5 || v["action"] != "monitor" || v["stage"] != "" || v["status"] != float64(200) {
		return false
	}
	stamp, _ := v["time"].(float64)
	subject, _ := v["subject"].(string)
	return stamp > 0 && subject != ""
}
func latencyEvents(events []Event) map[int]bool {
	result := map[int]bool{}
	type stream struct{ host, node, source, unit, container, pid, cmd string }
	pending := map[stream][]int{}
	for i, e := range events {
		m := strings.TrimSpace(e.Message)
		if strings.HasPrefix(m, "{") && strings.Contains(m, "http.slow") {
			var h struct {
				Event        string
				Status       int
				Duration     int64 `json:"duration_ms"`
				Method, Path string
				Error        any
			}
			if json.Unmarshal([]byte(m), &h) == nil && h.Event == "http.slow" && h.Status >= 200 && h.Status < 300 && h.Duration > 0 && h.Method != "" && strings.HasPrefix(h.Path, "/") && h.Error == nil {
				result[i] = true
			}
		}
		if len(pending) == 0 && m != "[perf] slow-api {" {
			continue
		}
		k := stream{e.Host, e.NodeID, e.Source, e.Unit, e.Container, e.PID, e.Command}
		if m == "[perf] slow-api {" {
			pending[k] = []int{i}
			continue
		}
		block := pending[k]
		if len(block) == 0 {
			continue
		}
		if e.Time.Before(events[block[len(block)-1]].Time) || e.Time.Sub(events[block[0]].Time) > time.Second || !slowFields[len(block)].MatchString(m) {
			delete(pending, k)
			continue
		}
		block = append(block, i)
		if len(block) < len(slowFields) {
			pending[k] = block
			continue
		}
		for _, idx := range block {
			result[idx] = true
		}
		delete(pending, k)
	}
	return result
}
