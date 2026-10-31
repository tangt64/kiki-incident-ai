package collector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Push는 노드 journal JSON Lines를 중앙 Incident API에 전송한다.
func Push(ctx context.Context, client *http.Client, origin, token, host, source string, body io.Reader, allowRemoteHTTP bool) error {
	u, err := url.Parse(origin)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("server URL must be an HTTP(S) origin")
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) && !allowRemoteHTTP {
		return errors.New("remote incident server requires HTTPS")
	}
	if strings.TrimSpace(token) == "" || strings.TrimSpace(host) == "" || strings.TrimSpace(source) == "" {
		return errors.New("token, host and source are required")
	}
	u.Path = "/api/collect"
	q := u.Query()
	q.Set("host", host)
	q.Set("source", source)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), io.LimitReader(body, (10<<20)+1))
	if err != nil {
		return err
	}
	req.Header.Set("X-Incident-Token", token)
	req.Header.Set("Content-Type", "application/x-ndjson")
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("push journal: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("incident server returned HTTP %d", resp.StatusCode)
	}
	return nil
}
