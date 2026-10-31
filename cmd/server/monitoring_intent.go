package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var percentIntent = regexp.MustCompile(`([0-9]{1,3})(?:\s*)(?:%|퍼센트)`)
var durationIntent = regexp.MustCompile(`([0-9]{1,3})\s*(분|초|minutes?|seconds?|m\b|s\b)`)
var serviceIntent = regexp.MustCompile(`(?:^|[\s,])([a-zA-Z0-9][a-zA-Z0-9_.@-]{0,100}\.service)(?:$|[\s,])`)

func monitoringIntent(question, key string) (float64, string, string, string) {
	threshold := 90.0
	duration := "5m"
	unit := ""
	if m := percentIntent.FindStringSubmatch(question); len(m) > 1 {
		n, _ := strconv.Atoi(m[1])
		if n > 0 && n <= 100 {
			threshold = float64(n)
		}
	}
	if m := durationIntent.FindStringSubmatch(question); len(m) > 2 {
		n, _ := strconv.Atoi(m[1])
		if n > 0 && n <= 120 {
			suffix := "m"
			if m[2] == "초" || strings.HasPrefix(m[2], "s") {
				suffix = "s"
			}
			duration = fmt.Sprintf("%d%s", n, suffix)
		}
	}
	if m := serviceIntent.FindStringSubmatch(question); len(m) > 1 {
		unit = m[1]
	}
	q := strings.ToLower(question)
	if unit == "" {
		for _, name := range []string{"nginx", "httpd", "sshd", "kubelet", "containerd", "gatewayd"} {
			if strings.Contains(q, name) {
				unit = name + ".service"
				break
			}
		}
	}
	expr := map[string]string{"cpu_percent": `100 * (1 - avg(rate(node_cpu_seconds_total{mode="idle"}[5m])))`, "memory_percent": `100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)`, "disk_percent": `100 * (1 - node_filesystem_avail_bytes{fstype!~"tmpfs|overlay"} / node_filesystem_size_bytes{fstype!~"tmpfs|overlay"})`, "up": `up{job="node"}`}[key]
	if key == "up" {
		expr += " == 0"
	} else {
		expr += fmt.Sprintf(" >= %.0f", threshold)
	}
	return threshold, duration, unit, expr
}
