package collector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxGatewayResponse = 10 << 20

// Gatewayd는 systemd-journal-gatewayd의 JSON Lines 응답을 읽는다.
type Gatewayd struct {
	Client *http.Client
	// AllowRemoteHTTP는 격리된 실습망에서만 원격 평문 HTTP를 허용한다.
	AllowRemoteHTTP bool
}

func (g Gatewayd) Fetch(ctx context.Context, baseURL, unit string, limit int) ([]byte, string, error) {
	if limit < 1 || limit > 10000 {
		return nil, "", errors.New("gatewayd limit must be 1..10000")
	}
	u, err := url.Parse(baseURL)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, "", errors.New("gatewayd URL must be an HTTP(S) origin")
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) && !g.AllowRemoteHTTP {
		return nil, "", errors.New("remote gatewayd requires HTTPS")
	}
	u.Path = "/entries"
	q := u.Query()
	if strings.TrimSpace(unit) != "" {
		q.Set("_SYSTEMD_UNIT", unit)
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Range", fmt.Sprintf("entries=:-%d:%d", limit, limit))
	client := g.Client
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("gatewayd request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return nil, "", fmt.Errorf("gatewayd returned HTTP %d", resp.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return nil, "", errors.New("gatewayd did not return JSON Lines")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxGatewayResponse+1))
	if err != nil {
		return nil, "", err
	}
	if len(b) > maxGatewayResponse {
		return nil, "", errors.New("gatewayd response exceeds 10 MiB")
	}
	scan := bufio.NewScanner(bytes.NewReader(b))
	scan.Buffer(make([]byte, 4096), 1<<20)
	count := 0
	for scan.Scan() {
		line := bytes.TrimSpace(scan.Bytes())
		if len(line) == 0 {
			continue
		}
		var entry map[string]json.RawMessage
		if err := json.Unmarshal(line, &entry); err != nil || entry == nil {
			return nil, "", errors.New("gatewayd returned an invalid journal entry")
		}
		count++
		if count > limit {
			return nil, "", errors.New("gatewayd returned more entries than requested")
		}
	}
	if err := scan.Err(); err != nil {
		return nil, "", err
	}
	return b, "gatewayd:" + u.Hostname() + ":" + strconv.Itoa(port(u)), nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func port(u *url.URL) int {
	if p, err := strconv.Atoi(u.Port()); err == nil {
		return p
	}
	if u.Scheme == "https" {
		return 443
	}
	return 80
}
