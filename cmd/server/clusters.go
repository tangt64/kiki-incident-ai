package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// 클라우드 자산은 기존 SSH 감시 노드와 구분해 보관한다.
type cloudNode struct {
	ID      string `json:"id"`
	Kind    string `json:"kind,omitempty"`
	Name    string `json:"name"`
	Address string `json:"address,omitempty"`
	Status  string `json:"status"`
	Detail  string `json:"detail,omitempty"`
}

type cloudCluster struct {
	ID                  string      `json:"id"`
	Name                string      `json:"name"`
	Provider            string      `json:"provider"`
	Endpoint            string      `json:"endpoint"`
	Project             string      `json:"project,omitempty"`
	Region              string      `json:"region,omitempty"`
	Interface           string      `json:"interface,omitempty"`
	Username            string      `json:"username,omitempty"`
	UserDomain          string      `json:"user_domain,omitempty"`
	ProjectDomain       string      `json:"project_domain,omitempty"`
	AuthMethod          string      `json:"auth_method,omitempty"`
	AppCredentialID     string      `json:"app_credential_id,omitempty"`
	AppCredentialSecret string      `json:"app_credential_secret,omitempty"`
	Password            string      `json:"password,omitempty"`
	Token               string      `json:"token,omitempty"`
	CACert              string      `json:"ca_cert,omitempty"`
	Nodes               []cloudNode `json:"nodes"`
	LastSync            time.Time   `json:"last_sync,omitempty"`
	LastError           string      `json:"last_error,omitempty"`
}

func (c cloudCluster) public() cloudCluster {
	c.Password, c.Token, c.CACert, c.AppCredentialID, c.AppCredentialSecret = "", "", "", "", ""
	return c
}

type clusterRegistry struct {
	mu    sync.Mutex
	path  string
	items []cloudCluster
}

func openClusters(path string) (*clusterRegistry, error) {
	r := &clusterRegistry{path: path, items: []cloudCluster{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(data, &r.items); err != nil {
		return nil, fmt.Errorf("클러스터 설정 읽기: %w", err)
	}
	return r, nil
}

func (r *clusterRegistry) save() error {
	if err := os.MkdirAll(filepath.Dir(r.path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(r.items, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(r.path), ".clusters-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = f.Chmod(0600); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), r.path)
}

func validClusterEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("유효한 HTTP(S) API 주소가 필요합니다")
	}
	if u.Scheme == "http" {
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !(ip.IsPrivate() || ip.IsLoopback()) {
			return errors.New("HTTP는 사설 IP 또는 localhost IP에서만 허용됩니다")
		}
	}
	return nil
}

func cloudClient(c cloudCluster) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if c.CACert != "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(c.CACert)) {
			return nil, errors.New("CA 인증서 형식을 확인하세요")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func cloudJSON(ctx context.Context, client *http.Client, method, endpoint, token string, body any, out any) (http.Header, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		if method == "POST" {
			req.Header.Set("Authorization", "Bearer "+token)
		} else {
			req.Header.Set("X-Auth-Token", token)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("원격 API가 HTTP %d 응답을 반환했습니다", resp.StatusCode)
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out); err != nil {
		return nil, err
	}
	return resp.Header, nil
}

func (c cloudCluster) discover(ctx context.Context) ([]cloudNode, error) {
	client, err := cloudClient(c)
	if err != nil {
		return nil, err
	}
	if c.Provider == "kubernetes" {
		req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(c.Endpoint, "/")+"/api/v1/nodes", nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+c.Token)
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("Kubernetes API가 HTTP %d 응답을 반환했습니다", resp.StatusCode)
		}
		var result struct {
			Items []struct {
				Metadata struct{ Name, UID string } `json:"metadata"`
				Status   struct {
					Addresses  []struct{ Type, Address string } `json:"addresses"`
					Conditions []struct{ Type, Status string }  `json:"conditions"`
				} `json:"status"`
			} `json:"items"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&result); err != nil {
			return nil, err
		}
		nodes := make([]cloudNode, 0, len(result.Items))
		for _, item := range result.Items {
			n := cloudNode{ID: item.Metadata.UID, Name: item.Metadata.Name, Status: "unknown"}
			for _, a := range item.Status.Addresses {
				if a.Type == "InternalIP" {
					n.Address = a.Address
					break
				}
			}
			for _, cond := range item.Status.Conditions {
				if cond.Type == "Ready" {
					if cond.Status == "True" {
						n.Status = "ready"
					} else {
						n.Status = "not_ready"
					}
					break
				}
			}
			nodes = append(nodes, n)
		}
		return nodes, nil
	}
	compute, token, err := c.computeSession(ctx, client)
	if err != nil {
		return nil, err
	}
	nodes := []cloudNode{}
	seen := map[string]bool{}
	marker := ""
	completed := false
	for pageNumber := 0; pageNumber < 1000; pageNumber++ {
		endpoint := strings.TrimRight(compute, "/") + "/servers/detail"
		if marker != "" {
			endpoint += "?marker=" + url.QueryEscape(marker)
		}
		var page struct {
			Servers []struct {
				ID, Name, Status string
				Addresses        map[string][]struct {
					Addr string `json:"addr"`
					Type string `json:"OS-EXT-IPS:type"`
				} `json:"addresses"`
				Host string `json:"OS-EXT-SRV-ATTR:host"`
			} `json:"servers"`
			Links []struct {
				Rel string `json:"rel"`
			} `json:"servers_links"`
		}
		if _, err := cloudJSON(ctx, client, "GET", endpoint, token, nil, &page); err != nil {
			return nil, fmt.Errorf("VM 목록 %d쪽 조회: %w", pageNumber+1, err)
		}
		for _, s := range page.Servers {
			if s.ID == "" || seen[s.ID] {
				continue
			}
			seen[s.ID] = true
			n := cloudNode{ID: s.ID, Kind: "vm", Name: s.Name, Status: strings.ToLower(s.Status), Detail: s.Host}
			for _, addresses := range s.Addresses {
				for _, a := range addresses {
					if a.Type == "fixed" || n.Address == "" {
						n.Address = a.Addr
					}
					if a.Type == "fixed" {
						break
					}
				}
				if n.Address != "" {
					break
				}
			}
			nodes = append(nodes, n)
		}
		if len(nodes) > 100000 {
			return nil, errors.New("VM 목록이 최대 허용 개수를 초과했습니다")
		}
		hasNext := false
		for _, link := range page.Links {
			if link.Rel == "next" {
				hasNext = true
				break
			}
		}
		if !hasNext {
			completed = true
			break
		}
		if len(page.Servers) == 0 || page.Servers[len(page.Servers)-1].ID == "" || page.Servers[len(page.Servers)-1].ID == marker {
			return nil, errors.New("VM 목록의 다음 페이지 표시가 유효하지 않습니다")
		}
		marker = page.Servers[len(page.Servers)-1].ID
	}
	if !completed {
		return nil, errors.New("VM 목록 페이지 한도를 초과했습니다")
	}
	// 하이퍼바이저 조회 권한이 없더라도 프로젝트 VM 목록은 유지한다.
	var hosts struct {
		Hypervisors []struct {
			ID     json.RawMessage `json:"id"`
			Name   string          `json:"hypervisor_hostname"`
			IP     string          `json:"host_ip"`
			State  string          `json:"state"`
			Status string          `json:"status"`
		} `json:"hypervisors"`
	}
	if _, err := cloudJSON(ctx, client, "GET", strings.TrimRight(compute, "/")+"/os-hypervisors", token, nil, &hosts); err == nil {
		for _, host := range hosts.Hypervisors {
			id := strings.Trim(string(host.ID), "\"")
			if id == "" || id == "null" {
				id = host.Name
			}
			nodes = append(nodes, cloudNode{ID: id, Kind: "hypervisor", Name: host.Name, Address: host.IP, Status: strings.ToLower(host.State), Detail: host.Status})
		}
	}
	return nodes, nil
}

func (c cloudCluster) computeSession(ctx context.Context, client *http.Client) (string, string, error) {
	identity := strings.TrimRight(c.Endpoint, "/")
	if !strings.HasSuffix(identity, "/v3") {
		identity += "/v3"
	}
	var auth struct {
		Token struct {
			Catalog []struct {
				Type      string                                    `json:"type"`
				Endpoints []struct{ Interface, Region, URL string } `json:"endpoints"`
			} `json:"catalog"`
		} `json:"token"`
	}
	var body any
	if c.AuthMethod == "application_credential" {
		body = map[string]any{"auth": map[string]any{"identity": map[string]any{"methods": []string{"application_credential"}, "application_credential": map[string]string{"id": c.AppCredentialID, "secret": c.AppCredentialSecret}}}}
	} else {
		body = map[string]any{"auth": map[string]any{"identity": map[string]any{"methods": []string{"password"}, "password": map[string]any{"user": map[string]any{"name": c.Username, "password": c.Password, "domain": map[string]string{"name": c.UserDomain}}}}, "scope": map[string]any{"project": map[string]any{"name": c.Project, "domain": map[string]string{"name": c.ProjectDomain}}}}}
	}
	headers, err := cloudJSON(ctx, client, "POST", identity+"/auth/tokens", "", body, &auth)
	if err != nil {
		return "", "", err
	}
	token := headers.Get("X-Subject-Token")
	if token == "" {
		return "", "", errors.New("Keystone 인증 응답에 토큰이 없습니다")
	}
	compute := ""
	for _, service := range auth.Token.Catalog {
		if service.Type == "compute" {
			for _, ep := range service.Endpoints {
				if ep.Interface == c.Interface && (c.Region == "" || ep.Region == c.Region) {
					compute = ep.URL
					break
				}
			}
		}
	}
	if compute == "" {
		return "", "", errors.New("서비스 카탈로그에서 해당 Compute endpoint를 찾지 못했습니다")
	}
	if err := validClusterEndpoint(compute); err != nil {
		return "", "", fmt.Errorf("Compute endpoint: %w", err)
	}
	return strings.TrimRight(compute, "/"), token, nil
}

func (r *clusterRegistry) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/clusters", func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		list := make([]cloudCluster, len(r.items))
		for i, c := range r.items {
			list[i] = c.public()
		}
		respond(w, 200, list)
	})
	mux.HandleFunc("POST /api/clusters", func(w http.ResponseWriter, req *http.Request) {
		var c cloudCluster
		if !decode(w, req, &c) {
			return
		}
		c.Name, c.Endpoint = strings.TrimSpace(c.Name), strings.TrimSpace(c.Endpoint)
		if len(c.Name) == 0 || len(c.Name) > 80 || validClusterEndpoint(c.Endpoint) != nil {
			http.Error(w, "이름과 API 주소를 확인하세요", 400)
			return
		}
		if c.Provider == "openstack" {
			if c.AuthMethod == "" {
				c.AuthMethod = "password"
			}
			switch c.AuthMethod {
			case "password":
				if c.Username == "" || c.Password == "" || c.Project == "" || c.AppCredentialID != "" || c.AppCredentialSecret != "" {
					http.Error(w, "OpenStack 사용자·비밀번호·프로젝트를 확인하세요", 400)
					return
				}
			case "application_credential":
				if c.AppCredentialID == "" || c.AppCredentialSecret == "" || c.Password != "" || c.Username != "" {
					http.Error(w, "애플리케이션 자격 증명 ID·비밀값을 확인하세요", 400)
					return
				}
			default:
				http.Error(w, "지원하지 않는 OpenStack 인증 방식입니다", 400)
				return
			}
			if c.UserDomain == "" {
				c.UserDomain = "Default"
			}
			if c.ProjectDomain == "" {
				c.ProjectDomain = "Default"
			}
			if c.Interface == "" {
				c.Interface = "public"
			}
			if c.Interface != "public" && c.Interface != "internal" {
				http.Error(w, "카탈로그 인터페이스를 확인하세요", 400)
				return
			}
		} else if c.Provider == "kubernetes" {
			if c.Token == "" {
				http.Error(w, "Kubernetes 읽기 권한 토큰이 필요합니다", 400)
				return
			}
			c.AuthMethod, c.AppCredentialID, c.AppCredentialSecret = "", "", ""
			c.Username, c.Password, c.Project = "", "", ""
		} else {
			http.Error(w, "지원하지 않는 클러스터 유형입니다", 400)
			return
		}
		if len(c.Password) > 4096 || len(c.AppCredentialSecret) > 4096 || len(c.AppCredentialID) > 256 || len(c.Token) > 8192 || len(c.CACert) > 65536 {
			http.Error(w, "인증 정보가 너무 깁니다", 400)
			return
		}
		if c.Provider == "openstack" {
			c.Token = ""
		}
		id := make([]byte, 12)
		if _, err := rand.Read(id); err != nil {
			http.Error(w, "ID 생성 실패", 500)
			return
		}
		c.ID = hex.EncodeToString(id)
		c.Nodes = []cloudNode{}
		c.LastError = ""
		c.LastSync = time.Time{}
		r.mu.Lock()
		defer r.mu.Unlock()
		if len(r.items) >= 50 {
			http.Error(w, "클러스터 등록 한도에 도달했습니다", 400)
			return
		}
		r.items = append(r.items, c)
		if err := r.save(); err != nil {
			r.items = r.items[:len(r.items)-1]
			http.Error(w, "설정 저장 실패", 500)
			return
		}
		respond(w, 201, c.public())
	})
	mux.HandleFunc("DELETE /api/clusters/{id}", func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		for i, c := range r.items {
			if c.ID == req.PathValue("id") {
				old := r.items
				r.items = append(append([]cloudCluster{}, old[:i]...), old[i+1:]...)
				if err := r.save(); err != nil {
					r.items = old
					http.Error(w, "설정 저장 실패", 500)
					return
				}
				respond(w, 200, map[string]bool{"deleted": true})
				return
			}
		}
		http.Error(w, "클러스터를 찾지 못했습니다", 404)
	})
	mux.HandleFunc("POST /api/clusters/{id}/sync", func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		var c cloudCluster
		found := false
		for _, item := range r.items {
			if item.ID == req.PathValue("id") {
				c = item
				found = true
				break
			}
		}
		r.mu.Unlock()
		if !found {
			http.Error(w, "클러스터를 찾지 못했습니다", 404)
			return
		}
		ctx, cancel := context.WithTimeout(req.Context(), 25*time.Second)
		defer cancel()
		nodes, err := c.discover(ctx)
		r.mu.Lock()
		defer r.mu.Unlock()
		for i := range r.items {
			if r.items[i].ID == c.ID {
				old := r.items[i]
				if err != nil {
					r.items[i].LastError = err.Error()
				} else {
					r.items[i].Nodes = nodes
					r.items[i].LastSync = time.Now().UTC()
					r.items[i].LastError = ""
				}
				if saveErr := r.save(); saveErr != nil {
					r.items[i] = old
					http.Error(w, "동기화 결과 저장 실패", 500)
					return
				}
				if err != nil {
					http.Error(w, "동기화 실패: "+err.Error(), 502)
					return
				}
				respond(w, 200, r.items[i].public())
				return
			}
		}
		http.Error(w, "클러스터를 찾지 못했습니다", 404)
	})
}

// 저장된 연결은 서비스가 살아 있는 동안 주기적으로 읽기 전용 동기화한다.
func (r *clusterRegistry) run(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				r.mu.Lock()
				items := append([]cloudCluster{}, r.items...)
				r.mu.Unlock()
				for _, c := range items {
					if ctx.Err() != nil {
						return
					}
					checkCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
					nodes, err := c.discover(checkCtx)
					cancel()
					r.mu.Lock()
					for i := range r.items {
						if r.items[i].ID != c.ID {
							continue
						}
						if err != nil {
							r.items[i].LastError = err.Error()
						} else {
							r.items[i].Nodes = nodes
							r.items[i].LastSync = time.Now().UTC()
							r.items[i].LastError = ""
						}
						if saveErr := r.save(); saveErr != nil {
							log.Printf("클러스터 동기화 결과 저장 실패: %v", saveErr)
						}
						break
					}
					r.mu.Unlock()
				}
			}
		}
	}()
}
