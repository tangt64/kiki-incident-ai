package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/securitypatch"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func patchSecret(file string) (string, error) {
	if file == "" {
		return "", nil
	}
	st, e := os.Lstat(file)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 1024 {
		return "", errors.New("private patch token file required")
	}
	b, e := os.ReadFile(file)
	if e != nil {
		return "", errors.New("patch token unavailable")
	}
	return strings.TrimSpace(string(b)), nil
}
func openSecurityPatching(dataPath string, store *core.Store, port func(string) int) (*securitypatch.Service, error) {
	dataPath, err := filepath.Abs(dataPath)
	if err != nil {
		return nil, errors.New("invalid patch controller data path")
	}
	url := os.Getenv("INCIDENT_SECURITY_WORKER_URL")
	readToken, controlToken := "", ""
	bindings := map[string]string{}
	if url != "" {
		var e error
		readToken, e = patchSecret(os.Getenv("INCIDENT_SECURITY_WORKER_READ_TOKEN_FILE"))
		if e != nil {
			return nil, e
		}
		controlToken, e = patchSecret(os.Getenv("INCIDENT_SECURITY_WORKER_CONTROL_TOKEN_FILE"))
		if e != nil {
			return nil, e
		}
		if file := os.Getenv("INCIDENT_SECURITY_PATCH_BINDINGS_FILE"); file != "" {
			st, e := os.Lstat(file)
			if e != nil || !st.Mode().IsRegular() || st.Size() > 65536 {
				return nil, errors.New("patch node bindings unavailable")
			}
			b, e := os.ReadFile(file)
			if e != nil || json.Unmarshal(b, &bindings) != nil || len(bindings) > 1000 {
				return nil, errors.New("invalid patch node bindings")
			}
		}
	}
	return securitypatch.New(securitypatch.Config{URL: url, ReadToken: readToken, ControlToken: controlToken, StatePath: filepath.Clean(dataPath) + ".security-patches.json", ExecutionEnabled: os.Getenv("INCIDENT_SECURITY_PATCH_EXECUTION_ENABLED") == "true"}, securitypatch.Callbacks{
		Actor: func(r *http.Request) securitypatch.Actor {
			p, _ := r.Context().Value(principalKey{}).(issuedToken)
			return securitypatch.Actor{ID: p.ID, Label: p.Label, Role: p.Role}
		},
		Resolve: func(targets []securitypatch.PatchTarget) ([]securitypatch.Target, error) {
			nodes := store.Nodes()
			out := []securitypatch.Target{}
			for _, t := range targets {
				host, ok := bindings[t.ID]
				if !ok {
					return nil, errors.New("unmapped patch target")
				}
				found := false
				for _, node := range nodes {
					if node.Host == host && node.Registered && node.Address != "" {
						out = append(out, securitypatch.Target{Host: host, WorkKey: fmt.Sprintf("%s:%d", node.Address, port(host))})
						found = true
						break
					}
				}
				if !found {
					return nil, errors.New("unregistered patch node")
				}
			}
			return out, nil
		},
		Acquire: func(ctx context.Context, host, target, kind string) (func(), error) {
			return store.AcquireNodeWork(ctx, host, target, kind)
		},
	})
}
