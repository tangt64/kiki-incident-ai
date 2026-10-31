package collector

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

var dnsLabel = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// TargetRegistry는 웹에서 등록한 gatewayd 대상을 파일에 보존한다.
type TargetRegistry struct {
	Path      string
	LegacyURL string
	mu        sync.Mutex
}

type TargetInput struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Host    string `json:"host"`
	Scheme  string `json:"scheme"`
	Port    int    `json:"port"`
}

func (r *TargetRegistry) List() ([]Target, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.load()
}

// UpdateHostAddress preserves target IDs and ports when a registered node moves.
func (r *TargetRegistry) UpdateHostAddress(host, address string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !validGatewayHost(address) {
		return errors.New("유효한 서버 IP 또는 DNS 이름을 입력하세요")
	}
	list, err := r.load()
	if err != nil {
		return err
	}
	changed := false
	for i := range list {
		if list[i].Host != host {
			continue
		}
		u, err := url.Parse(list[i].URL)
		if err != nil {
			return err
		}
		if u.Scheme == "http" {
			ip := net.ParseIP(address)
			if ip == nil || !(ip.IsPrivate() || ip.IsLoopback()) {
				return errors.New("HTTP journal 대상은 사설망 또는 루프백 IP에서만 허용됩니다")
			}
		}
		u.Host = net.JoinHostPort(address, u.Port())
		list[i].URL = u.String()
		changed = true
	}
	if !changed {
		return nil
	}
	if err := ValidateTargets(list); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, target := range list {
		if seen[target.URL] {
			return errors.New("변경할 주소가 기존 journal 대상과 중복됩니다")
		}
		seen[target.URL] = true
	}
	return r.write(list)
}

// RemoveHost removes explicit node associations; shared or legacy targets remain.
func (r *TargetRegistry) RemoveHost(host string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	list, err := r.load()
	if err != nil {
		return err
	}
	remaining := []Target{}
	for _, target := range list {
		if target.Host != host {
			remaining = append(remaining, target)
		}
	}
	if len(remaining) == len(list) {
		return nil
	}
	if r.Path == "" {
		return errors.New("gatewayd target registry path is required")
	}
	if err := os.MkdirAll(filepath.Dir(r.Path), 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(r.Path), ".gatewayd-targets-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if err := json.NewEncoder(tmp).Encode(remaining); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), r.Path)
}

func (r *TargetRegistry) load() ([]Target, error) {
	if r.Path == "" {
		return LoadTargets("", r.LegacyURL)
	}
	if _, err := os.Stat(r.Path); errors.Is(err, os.ErrNotExist) {
		return LoadTargets("", r.LegacyURL)
	} else if err != nil {
		return nil, err
	}
	return LoadTargets(r.Path, "")
}

func (r *TargetRegistry) Add(input TargetInput) (Target, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.Path == "" {
		return Target{}, errors.New("gatewayd target registry path is required")
	}
	input.Name = strings.TrimSpace(input.Name)
	input.Address = strings.TrimSpace(input.Address)
	input.Host = strings.TrimSpace(input.Host)
	if input.Name == "" || len(input.Name) > 100 || strings.ContainsAny(input.Name, "\r\n") {
		return Target{}, errors.New("표시 이름은 1~100자로 입력하세요")
	}
	if !validGatewayHost(input.Address) {
		return Target{}, errors.New("유효한 서버 IP 또는 DNS 이름을 입력하세요")
	}
	if input.Host != "" && !validGatewayHost(input.Host) {
		return Target{}, errors.New("유효한 노드 호스트명을 입력하세요")
	}
	if input.Port < 1 || input.Port > 65535 {
		return Target{}, errors.New("포트는 1~65535여야 합니다")
	}
	if input.Scheme != "http" && input.Scheme != "https" {
		return Target{}, errors.New("HTTP 또는 HTTPS를 선택하세요")
	}
	if input.Scheme == "http" {
		ip := net.ParseIP(input.Address)
		if ip == nil || !(ip.IsPrivate() || ip.IsLoopback()) {
			return Target{}, errors.New("HTTP는 사설망 또는 루프백 IP에서만 허용됩니다")
		}
	}
	list, err := r.load()
	if err != nil {
		return Target{}, err
	}
	if len(list) >= 100 {
		return Target{}, errors.New("gatewayd 대상은 최대 100개입니다")
	}
	endpoint := (&url.URL{Scheme: input.Scheme, Host: net.JoinHostPort(input.Address, strconv.Itoa(input.Port))}).String()
	for _, existing := range list {
		if existing.URL == endpoint {
			return Target{}, errors.New("이미 등록된 gatewayd 주소입니다")
		}
	}
	if input.Host == "" {
		input.Host = input.Address
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return Target{}, err
	}
	target := Target{ID: "target-" + hex.EncodeToString(id[:]), Name: input.Name, URL: endpoint, Host: input.Host, AllowHTTP: input.Scheme == "http"}
	list = append(list, target)
	if err := ValidateTargets(list); err != nil {
		return Target{}, err
	}
	if err := os.MkdirAll(filepath.Dir(r.Path), 0700); err != nil {
		return Target{}, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(r.Path), ".gatewayd-targets-*")
	if err != nil {
		return Target{}, err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return Target{}, err
	}
	encoder := json.NewEncoder(tmp)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(list); err != nil {
		tmp.Close()
		return Target{}, err
	}
	if err := tmp.Close(); err != nil {
		return Target{}, err
	}
	if err := os.Rename(tmp.Name(), r.Path); err != nil {
		return Target{}, fmt.Errorf("gatewayd 대상 저장 실패: %w", err)
	}
	return target, nil
}

func (r *TargetRegistry) write(list []Target) error {
	if r.Path == "" {
		return errors.New("gatewayd target registry path is required")
	}
	if err := os.MkdirAll(filepath.Dir(r.Path), 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(r.Path), ".gatewayd-targets-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	encoder := json.NewEncoder(tmp)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(list); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), r.Path)
}

func validGatewayHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}
