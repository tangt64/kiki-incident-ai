package collector

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
)

var targetID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Target은 운영자가 등록한 gatewayd 서버 주소이다.
type Target struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	URL       string `json:"url"`
	Host      string `json:"host,omitempty"`
	AllowHTTP bool   `json:"allow_http,omitempty"`
}

func LoadTargets(path, legacyURL string) ([]Target, error) {
	var targets []Target
	if path == "" {
		if legacyURL == "" {
			return []Target{}, nil
		}
		targets = []Target{{ID: "default", Name: "기본 서버", URL: legacyURL}}
	} else {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if len(data) > 1<<20 {
			return nil, errors.New("gatewayd target configuration exceeds 1 MiB")
		}
		if err := json.Unmarshal(data, &targets); err != nil {
			return nil, fmt.Errorf("gatewayd target configuration: %w", err)
		}
	}
	if err := ValidateTargets(targets); err != nil {
		return nil, err
	}
	return targets, nil
}

func ValidateTargets(targets []Target) error {
	if len(targets) > 100 {
		return errors.New("too many gatewayd targets")
	}
	seen := make(map[string]bool)
	for i := range targets {
		t := &targets[i]
		if !targetID.MatchString(t.ID) || seen[t.ID] {
			return fmt.Errorf("invalid or duplicate gatewayd target ID: %q", t.ID)
		}
		seen[t.ID] = true
		u, err := url.Parse(t.URL)
		if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			return fmt.Errorf("invalid gatewayd URL for %s", t.ID)
		}
		if u.Scheme == "http" && !isLoopback(u.Hostname()) && !t.AllowHTTP {
			return fmt.Errorf("gatewayd target %s requires HTTPS", t.ID)
		}
		if strings.TrimSpace(t.Host) == "" {
			t.Host = u.Hostname()
		}
		if t.Name == "" {
			t.Name = t.ID
		}
	}
	return nil
}
