package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const userCookie = "kiki_session"

type localUser struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Admin     bool      `json:"admin"`
	Disabled  bool      `json:"disabled"`
	CreatedAt time.Time `json:"created_at"`
	Password  string    `json:"password_hash,omitempty"`
}
type loginSession struct {
	User    string    `json:"user"`
	Hash    string    `json:"hash"`
	CSRF    string    `json:"csrf"`
	Expires time.Time `json:"expires"`
}
type userData struct {
	Users    []localUser    `json:"users"`
	Sessions []loginSession `json:"sessions"`
}
type loginLimit struct {
	Count int
	Until time.Time
}
type userRegistry struct {
	mu       sync.Mutex
	path     string
	data     userData
	attempts map[string]loginLimit
	hashing  chan struct{}
	dummy    []byte
}

func openUsers(path string) (*userRegistry, error) {
	r := &userRegistry{path: path, attempts: map[string]loginLimit{}, hashing: make(chan struct{}, 4)}
	r.dummy, _ = bcrypt.GenerateFromPassword([]byte("not-a-real-account-password"), bcrypt.DefaultCost)
	b, e := os.ReadFile(path)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	if e == nil {
		if e = json.Unmarshal(b, &r.data); e != nil {
			return nil, e
		}
	}
	return r, nil
}
func secretString() string {
	var b [32]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic(e)
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func sessionHash(s string) string { b := sha256.Sum256([]byte(s)); return hex.EncodeToString(b[:]) }
func (r *userRegistry) saveLocked() error {
	if e := os.MkdirAll(filepath.Dir(r.path), 0700); e != nil {
		return e
	}
	b, e := json.MarshalIndent(r.data, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(r.path), ".users-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e == nil {
		e = closeErr
	}
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), r.path)
}
func publicUser(u localUser) localUser { u.Password = ""; return u }
func (r *userRegistry) removeSessionsLocked(id string) {
	kept := []loginSession{}
	for _, s := range r.data.Sessions {
		if s.User != id && s.Expires.After(time.Now()) {
			kept = append(kept, s)
		}
	}
	r.data.Sessions = kept
}
func (r *userRegistry) session(req *http.Request) (issuedToken, string, bool) {
	c, e := req.Cookie(userCookie)
	if e != nil || len(c.Value) != 43 {
		return issuedToken{}, "", false
	}
	hash := sessionHash(c.Value)
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.data.Sessions {
		if s.Hash != hash || !s.Expires.After(time.Now()) {
			continue
		}
		for _, u := range r.data.Users {
			if u.ID == s.User && !u.Disabled {
				role := "operator"
				if u.Admin {
					role = "admin"
				}
				return issuedToken{ID: u.ID, Label: u.Name, Role: role, ExpiresAt: &s.Expires}, s.CSRF, true
			}
		}
	}
	return issuedToken{}, "", false
}
func sameOrigin(req *http.Request) bool {
	origin := req.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, e := url.Parse(origin)
	return e == nil && (u.Scheme == "http" || u.Scheme == "https") && strings.EqualFold(u.Host, req.Host)
}
func sessionCookie(req *http.Request, value string, expires time.Time) *http.Cookie {
	host := req.Host
	if h, _, e := net.SplitHostPort(host); e == nil {
		host = h
	}
	return &http.Cookie{Name: userCookie, Value: value, Path: "/", Expires: expires, MaxAge: int(time.Until(expires).Seconds()), HttpOnly: true, Secure: req.TLS != nil || !loopbackHost(host), SameSite: http.SameSiteStrictMode}
}
func (r *userRegistry) allowLogin(req *http.Request, id string) bool {
	host, _, _ := net.SplitHostPort(req.RemoteAddr)
	key := host + "/" + strings.ToLower(id)
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	for k, v := range r.attempts {
		if now.After(v.Until) {
			delete(r.attempts, k)
		}
	}
	if len(r.attempts) >= 1024 {
		return false
	}
	v := r.attempts[key]
	if v.Count == 0 {
		v.Until = now.Add(5 * time.Minute)
	}
	v.Count++
	r.attempts[key] = v
	return v.Count <= 10
}
func (r *userRegistry) publicAuth(w http.ResponseWriter, req *http.Request) bool {
	if req.URL.Path == "/api/auth/status" && req.Method == "GET" {
		w.Header().Set("Cache-Control", "no-store")
		actor, csrf, ok := r.session(req)
		if !ok {
			respond(w, 200, map[string]any{"authenticated": false})
			return true
		}
		respond(w, 200, map[string]any{"authenticated": true, "id": actor.ID, "label": actor.Label, "role": actor.Role, "expires_at": actor.ExpiresAt, "user_login": true, "csrf_token": csrf})
		return true
	}
	if req.URL.Path != "/api/auth/login" {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if req.Method != "POST" {
		http.Error(w, "POST required", 405)
		return true
	}
	if !sameOrigin(req) || !strings.HasPrefix(req.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "same-origin JSON required", 403)
		return true
	}
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Remember bool   `json:"remember"`
	}
	if !decode(w, req, &in) {
		return true
	}
	in.Username = strings.ToLower(strings.TrimSpace(in.Username))
	if len(in.Username) > 64 || len(in.Password) > 72 || !r.allowLogin(req, in.Username) {
		w.Header().Set("Retry-After", "300")
		http.Error(w, "로그인 시도가 많습니다. 5분 후 다시 시도하세요.", 429)
		return true
	}
	select {
	case r.hashing <- struct{}{}:
		defer func() { <-r.hashing }()
	default:
		http.Error(w, "로그인 처리 중입니다. 잠시 후 다시 시도하세요.", 429)
		return true
	}
	r.mu.Lock()
	found := localUser{}
	for _, u := range r.data.Users {
		if u.ID == in.Username {
			found = u
		}
	}
	r.mu.Unlock()
	hash := r.dummy
	if found.Password != "" {
		hash = []byte(found.Password)
	}
	valid := bcrypt.CompareHashAndPassword(hash, []byte(in.Password)) == nil
	if !valid || found.ID == "" || found.Disabled {
		http.Error(w, "아이디 또는 비밀번호를 확인하세요.", 401)
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// Recheck after hashing, so simultaneous password reset/disable cannot issue a session.
	current := false
	for _, u := range r.data.Users {
		if u.ID == found.ID && u.Password == found.Password && !u.Disabled {
			found = u
			current = true
		}
	}
	if !current {
		http.Error(w, "다시 로그인하세요.", 401)
		return true
	}
	old := append([]loginSession{}, r.data.Sessions...)
	kept := []loginSession{}
	count := 0
	for i := len(old) - 1; i >= 0; i-- {
		s := old[i]
		if !s.Expires.After(time.Now()) {
			continue
		}
		if s.User == found.ID {
			count++
			if count >= 10 {
				continue
			}
		}
		kept = append(kept, s)
	}
	if len(kept) >= 1000 {
		http.Error(w, "로그인 세션 한도에 도달했습니다.", 429)
		return true
	}
	raw := secretString()
	ttl := 12 * time.Hour
	if in.Remember {
		ttl = 7 * 24 * time.Hour
	}
	expires := time.Now().Add(ttl)
	r.data.Sessions = append(kept, loginSession{User: found.ID, Hash: sessionHash(raw), CSRF: secretString(), Expires: expires})
	if e := r.saveLocked(); e != nil {
		r.data.Sessions = old
		http.Error(w, "로그인 저장 실패", 500)
		return true
	}
	http.SetCookie(w, sessionCookie(req, raw, expires))
	respond(w, 200, publicUser(found))
	return true
}
func (r *userRegistry) register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/auth/logout", func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		old := append([]loginSession{}, r.data.Sessions...)
		if c, e := req.Cookie(userCookie); e == nil {
			kept := []loginSession{}
			for _, s := range old {
				if s.Hash != sessionHash(c.Value) {
					kept = append(kept, s)
				}
			}
			r.data.Sessions = kept
		}
		if e := r.saveLocked(); e != nil {
			r.data.Sessions = old
			http.Error(w, "로그아웃 저장 실패", 500)
			return
		}
		c := sessionCookie(req, "", time.Now().Add(-time.Hour))
		c.MaxAge = -1
		http.SetCookie(w, c)
		respond(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /api/users", func(w http.ResponseWriter, req *http.Request) {
		actor, _ := req.Context().Value(principalKey{}).(issuedToken)
		if actor.Role != "admin" {
			http.Error(w, "관리자만 사용자 목록을 조회할 수 있습니다.", 403)
			return
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		out := []localUser{}
		for _, u := range r.data.Users {
			out = append(out, publicUser(u))
		}
		respond(w, 200, out)
	})
	mux.HandleFunc("POST /api/users", r.manage)
	mux.HandleFunc("PUT /api/users/{id}", r.manage)
	mux.HandleFunc("DELETE /api/users/{id}", r.manage)
	mux.HandleFunc("POST /api/auth/password", r.changePassword)
}

var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,63}$`)

func passwordHash(value string) (string, error) {
	if len(value) < 12 || len(value) > 72 {
		return "", errors.New("비밀번호는 12~72바이트로 입력하세요.")
	}
	b, e := bcrypt.GenerateFromPassword([]byte(value), bcrypt.DefaultCost)
	return string(b), e
}
func (r *userRegistry) manage(w http.ResponseWriter, req *http.Request) {
	actor, _ := req.Context().Value(principalKey{}).(issuedToken)
	if actor.Role != "admin" {
		http.Error(w, "관리자만 사용자를 관리할 수 있습니다.", 403)
		return
	}
	var in struct {
		Username string `json:"username"`
		Name     string `json:"name"`
		Password string `json:"password"`
		Admin    bool   `json:"admin"`
		Disabled bool   `json:"disabled"`
	}
	if req.Method != "DELETE" && !decode(w, req, &in) {
		return
	}
	id := req.PathValue("id")
	if req.Method == "POST" {
		id = strings.ToLower(strings.TrimSpace(in.Username))
	}
	in.Name = strings.TrimSpace(in.Name)
	if !usernamePattern.MatchString(id) {
		http.Error(w, "아이디는 영문 소문자·숫자·점·밑줄·하이픈 3~64자로 입력하세요.", 400)
		return
	}
	if req.Method != "DELETE" && (in.Name == "" || len(in.Name) > 100) {
		http.Error(w, "표시 이름은 1~100바이트로 입력하세요.", 400)
		return
	}
	hashed := ""
	if in.Password != "" || req.Method == "POST" {
		var e error
		hashed, e = passwordHash(in.Password)
		if e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	oldUsers := append([]localUser{}, r.data.Users...)
	oldSessions := append([]loginSession{}, r.data.Sessions...)
	idx := -1
	admins := 0
	for i, u := range r.data.Users {
		if u.ID == id {
			idx = i
		}
		if u.Admin && !u.Disabled {
			admins++
		}
	}
	if req.Method == "POST" {
		if idx >= 0 {
			http.Error(w, "이미 등록된 아이디입니다.", 409)
			return
		}
		if len(r.data.Users) >= 100 {
			http.Error(w, "사용자는 최대 100명입니다.", 400)
			return
		}
		if admins == 0 && (!in.Admin || in.Disabled) {
			http.Error(w, "첫 계정은 활성 관리자여야 합니다.", 400)
			return
		}
		r.data.Users = append(r.data.Users, localUser{ID: id, Name: in.Name, Admin: in.Admin, Disabled: in.Disabled, Password: hashed, CreatedAt: time.Now().UTC()})
	} else {
		if idx < 0 {
			http.Error(w, "사용자를 찾을 수 없습니다.", 404)
			return
		}
		u := r.data.Users[idx]
		if u.Admin && !u.Disabled && admins <= 1 && (req.Method == "DELETE" || !in.Admin || in.Disabled) {
			http.Error(w, "마지막 활성 관리자는 삭제·비활성화하거나 일반 사용자로 변경할 수 없습니다.", 409)
			return
		}
		if req.Method == "DELETE" {
			r.data.Users = append(r.data.Users[:idx], r.data.Users[idx+1:]...)
		} else {
			u.Name = in.Name
			u.Admin = in.Admin
			u.Disabled = in.Disabled
			if hashed != "" {
				u.Password = hashed
			}
			r.data.Users[idx] = u
		}
		r.removeSessionsLocked(id)
	}
	if e := r.saveLocked(); e != nil {
		r.data.Users = oldUsers
		r.data.Sessions = oldSessions
		http.Error(w, "사용자 저장 실패", 500)
		return
	}
	respond(w, 200, map[string]string{"id": id, "status": "saved"})
}
func (r *userRegistry) changePassword(w http.ResponseWriter, req *http.Request) {
	actor, _ := req.Context().Value(principalKey{}).(issuedToken)
	_, _, sessionOK := r.session(req)
	if !sessionOK {
		http.Error(w, "사용자 계정으로 로그인하세요.", 403)
		return
	}
	var in struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if !decode(w, req, &in) {
		return
	}
	if !r.allowLogin(req, actor.ID) {
		http.Error(w, "5분 후 다시 시도하세요.", 429)
		return
	}
	r.mu.Lock()
	u := localUser{}
	for _, x := range r.data.Users {
		if x.ID == actor.ID {
			u = x
		}
	}
	r.mu.Unlock()
	if len(in.Current) > 72 || bcrypt.CompareHashAndPassword([]byte(u.Password), []byte(in.Current)) != nil {
		http.Error(w, "현재 비밀번호가 올바르지 않습니다.", 400)
		return
	}
	hashed, e := passwordHash(in.New)
	if e != nil {
		http.Error(w, e.Error(), 400)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	oldUsers := append([]localUser{}, r.data.Users...)
	oldSessions := append([]loginSession{}, r.data.Sessions...)
	changed := false
	for i, x := range r.data.Users {
		if x.ID == actor.ID && x.Password == u.Password && !x.Disabled {
			r.data.Users[i].Password = hashed
			changed = true
		}
	}
	if !changed {
		http.Error(w, "사용자 정보가 변경되었습니다. 다시 로그인하세요.", 409)
		return
	}
	r.removeSessionsLocked(actor.ID)
	if e = r.saveLocked(); e != nil {
		r.data.Users = oldUsers
		r.data.Sessions = oldSessions
		http.Error(w, "비밀번호 저장 실패", 500)
		return
	}
	c := sessionCookie(req, "", time.Now().Add(-time.Hour))
	c.MaxAge = -1
	http.SetCookie(w, c)
	respond(w, 200, map[string]bool{"ok": true})
}
func validCSRF(req *http.Request, csrf string) bool {
	return sameOrigin(req) && csrf != "" && subtle.ConstantTimeCompare([]byte(req.Header.Get("X-CSRF-Token")), []byte(csrf)) == 1
}
