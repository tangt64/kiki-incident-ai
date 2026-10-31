package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type issuedToken struct {
	ID        string     `json:"id"`
	Label     string     `json:"label"`
	CreatedAt time.Time  `json:"created_at"`
	Hash      string     `json:"hash"`
	Role      string     `json:"role,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

type tokenRegistry struct {
	mu    sync.RWMutex
	path  string
	items []issuedToken
}

func openTokenRegistry(path string) (*tokenRegistry, error) {
	r := &tokenRegistry{path: path, items: []issuedToken{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &r.items); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *tokenRegistry) valid(value string) bool {
	_, ok := r.identity(value)
	return ok
}
func (r *tokenRegistry) identity(value string) (issuedToken, bool) {
	if len(value) < 20 {
		return issuedToken{}, false
	}
	hash := sha256.Sum256([]byte(value))
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, item := range r.items {
		stored, err := hex.DecodeString(item.Hash)
		if err == nil {
			if subtle.ConstantTimeCompare(hash[:], stored) == 1 && (item.ExpiresAt == nil || item.ExpiresAt.After(time.Now())) {
				if item.Role == "" {
					item.Role = "operator"
				}
				return item, true
			}
		}
	}
	return issuedToken{}, false
}

func (r *tokenRegistry) list() []issuedToken {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]issuedToken{}, r.items...)
}

func (r *tokenRegistry) create(label string) (issuedToken, string, error) {
	return r.createWithPolicy(label, "operator", nil)
}
func (r *tokenRegistry) createWithPolicy(label, role string, expires *time.Time) (issuedToken, string, error) {
	if role == "" {
		role = "operator"
	}
	if role != "admin" && role != "operator" && role != "viewer" && role != "knowledge-reader" {
		return issuedToken{}, "", errors.New("invalid token role")
	}
	if expires != nil && !expires.After(time.Now()) {
		return issuedToken{}, "", errors.New("token expiry must be in the future")
	}
	label = strings.TrimSpace(label)
	if label == "" || len(label) > 100 {
		return issuedToken{}, "", errors.New("token label must be 1..100 characters")
	}
	secret := make([]byte, 32)
	id := make([]byte, 8)
	if _, err := rand.Read(secret); err != nil {
		return issuedToken{}, "", err
	}
	if _, err := rand.Read(id); err != nil {
		return issuedToken{}, "", err
	}
	value := "kia_" + base64.RawURLEncoding.EncodeToString(secret)
	hash := sha256.Sum256([]byte(value))
	item := issuedToken{ID: hex.EncodeToString(id), Label: label, CreatedAt: time.Now().UTC(), Hash: hex.EncodeToString(hash[:]), Role: role, ExpiresAt: expires}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.items) >= 100 {
		return issuedToken{}, "", errors.New("token limit reached")
	}
	r.items = append(r.items, item)
	if err := r.save(); err != nil {
		r.items = r.items[:len(r.items)-1]
		return issuedToken{}, "", err
	}
	return item, value, nil
}

func (r *tokenRegistry) revoke(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, item := range r.items {
		if item.ID != id {
			continue
		}
		old := append([]issuedToken{}, r.items...)
		r.items = append(r.items[:i], r.items[i+1:]...)
		if err := r.save(); err != nil {
			r.items = old
			return err
		}
		return nil
	}
	return os.ErrNotExist
}

func (r *tokenRegistry) save() error {
	if err := os.MkdirAll(filepath.Dir(r.path), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(r.items, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(r.path), ".tokens-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), r.path)
}

func registerTokenRoutes(mux *http.ServeMux, root string, registry *tokenRegistry) {
	admin := func(w http.ResponseWriter, r *http.Request) bool {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Incident-Token")), []byte(root)) == 1 {
			return true
		}
		http.Error(w, "administrator token required", http.StatusForbidden)
		return false
	}
	mux.HandleFunc("GET /api/tokens", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		items := registry.list()
		public := make([]map[string]any, 0, len(items))
		for _, item := range items {
			role := item.Role
			if role == "" {
				role = "operator"
			}
			public = append(public, map[string]any{"id": item.ID, "label": item.Label, "created_at": item.CreatedAt, "role": role, "expires_at": item.ExpiresAt})
		}
		respond(w, http.StatusOK, map[string]any{"tokens": public, "root_token": "환경 변수 INCIDENT_API_TOKEN에서 관리"})
	})
	mux.HandleFunc("POST /api/tokens", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		var input struct {
			Label     string     `json:"label"`
			Role      string     `json:"role"`
			ExpiresAt *time.Time `json:"expires_at"`
		}
		if !decode(w, r, &input) {
			return
		}
		item, value, err := registry.createWithPolicy(input.Label, input.Role, input.ExpiresAt)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		respond(w, http.StatusCreated, map[string]any{"id": item.ID, "label": item.Label, "created_at": item.CreatedAt, "token": value, "role": item.Role, "expires_at": item.ExpiresAt})
	})
	mux.HandleFunc("DELETE /api/tokens/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !admin(w, r) {
			return
		}
		if err := registry.revoke(r.PathValue("id")); err != nil {
			http.Error(w, "token not found", http.StatusNotFound)
			return
		}
		respond(w, http.StatusOK, map[string]string{"status": "revoked"})
	})
}
