package core

import (
	"regexp"
	"strings"
	"time"
)

// Derived only for a single user-signal child. Never send a raw journal
// message, client address, SQL, credentials or user-supplied command to SSH.
type FollowProbe struct {
	Code    string
	Targets map[string][]int64
}

func followDomain(k string) bool {
	switch k {
	case "tls", "db-role", "db-query", "timeout", "fragment", "sandbox", "exit", "exec", "expires", "tcp", "stdin", "sweep", "db-io", "db-init", "db-auth", "db-owner":
		return true
	}
	return false
}

var missingExit = regexp.MustCompile("^conmon ([a-f0-9]{20}) .+/run/user/1002/libpod/tmp/persist/([a-f0-9]{64})/exit[.]")

func followProbe(k string, events []Evidence, source string) *FollowProbe {
	if len(events) == 0 || len(events) > 512 || !strings.HasPrefix(source, "ssh-journal:") {
		return nil
	}
	f := &FollowProbe{k, map[string][]int64{}}
	for _, e := range events {
		m := strings.TrimSpace(e.Message)
		id := e.Container
		if e.Source != source && e.Source != "loki:www.terminal-lab.kr" || id != "" && !containerUID.MatchString(id) {
			return nil
		}
		switch k {
		case "tls":
			if !strings.HasPrefix(m, "127.0.0.1:") || !strings.Contains(m, " https_in/1: SSL handshake failure") {
				return nil
			}
		case "expires":
			if id == "" || e.Source != source || e.Process != "conmon" || !strings.Contains(m, "GET /login HTTP/") {
				return nil
			}
		case "stdin":
			p := strings.Fields(m)
			if len(p) < 2 || len(p[1]) != 20 {
				return nil
			}
			id = p[1]
		case "exit":
			g := missingExit.FindStringSubmatch(m)
			if len(g) != 3 || !strings.HasPrefix(g[2], g[1]) {
				return nil
			}
			id = g[2]
		case "sandbox":
			if !strings.Contains(m, "x-sandbox") || len(events) != 2 || events[1].Time.Sub(events[0].Time) > time.Second {
				return nil
			}
		case "db-role", "timeout", "perf", "fragment", "db-io", "db-init", "db-owner", "db-auth":
			if id == "" || e.Process != "conmon" || e.Source != source {
				return nil
			}
		}
		if id == "" {
			id = "journal"
		}
		f.Targets[id] = append(f.Targets[id], e.Time.UnixMicro())
	}
	if len(f.Targets) > 20 {
		return nil
	}
	return f
}
