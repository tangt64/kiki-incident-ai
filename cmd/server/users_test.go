package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func userTestApp(t *testing.T) (*userRegistry, http.Handler) {
	t.Helper()
	r, e := openUsers(filepath.Join(t.TempDir(), "users.json"))
	if e != nil {
		t.Fatal(e)
	}
	return r, userTestHandler(r)
}
func userTestHandler(r *userRegistry) http.Handler {
	mux := http.NewServeMux()
	r.register(mux)
	mux.HandleFunc("POST /api/incidents/example/approve", func(w http.ResponseWriter, req *http.Request) {
		var in struct {
			Engineer string `json:"engineer"`
		}
		if !decode(w, req, &in) {
			return
		}
		respond(w, 200, in)
	})
	return apiAccess("root-secret", &tokenRegistry{}, mux, r)
}
func userReq(h http.Handler, method, path, token string, c *http.Cookie, csrf string, body any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(method, "https://example.test"+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://example.test")
	req.Header.Set("X-Incident-Token", token)
	req.Header.Set("X-CSRF-Token", csrf)
	if c != nil {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}
func createTestUser(t *testing.T, h http.Handler, id string, admin bool) {
	t.Helper()
	w := userReq(h, "POST", "/api/users", "root-secret", nil, "", map[string]any{"username": id, "name": "엔지니어 " + id, "password": "test-password-strong", "admin": admin})
	if w.Code != 200 {
		t.Fatalf("create %d %s", w.Code, w.Body.String())
	}
}
func loginTestUser(t *testing.T, h http.Handler, id string) (*http.Cookie, string) {
	t.Helper()
	w := userReq(h, "POST", "/api/auth/login", "", nil, "", map[string]any{"username": id, "password": "test-password-strong", "remember": true})
	if w.Code != 200 {
		t.Fatalf("login %d %s", w.Code, w.Body.String())
	}
	c := w.Result().Cookies()[0]
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode {
		t.Fatal("insecure cookie")
	}
	w = userReq(h, "GET", "/api/session", "", c, "", nil)
	var data struct {
		CSRF string `json:"csrf_token"`
	}
	json.Unmarshal(w.Body.Bytes(), &data)
	if data.CSRF == "" {
		t.Fatal("missing CSRF")
	}
	return c, data.CSRF
}
func TestUserLoginPersistenceAndIdentity(t *testing.T) {
	r, h := userTestApp(t)
	createTestUser(t, h, "admin", true)
	createTestUser(t, h, "operator", false)
	c, csrf := loginTestUser(t, h, "operator")
	w := userReq(h, "POST", "/api/incidents/example/approve", "", c, csrf, map[string]string{"engineer": "spoofed"})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "엔지니어 operator (operator)") {
		t.Fatalf("actor %d %s", w.Code, w.Body.String())
	}
	for _, method := range []string{"GET", "POST"} {
		w = userReq(h, method, "/api/users", "", c, csrf, map[string]any{"username": "attacker", "name": "attacker", "password": "test-password-strong", "admin": true})
		if w.Code != 403 {
			t.Fatalf("ordinary user manages accounts %d", w.Code)
		}
	}
	w = userReq(h, "POST", "/api/incidents/example/approve", "", c, "", map[string]string{})
	if w.Code != 403 {
		t.Fatal("CSRF accepted")
	}
	req := httptest.NewRequest("POST", "https://example.test/api/incidents/example/approve", strings.NewReader(`{}`))
	req.AddCookie(c)
	req.Header.Set("Origin", "https://evil.test")
	req.Header.Set("X-CSRF-Token", csrf)
	ww := httptest.NewRecorder()
	h.ServeHTTP(ww, req)
	if ww.Code != 403 {
		t.Fatal("cross origin accepted")
	}
	raw, e := os.ReadFile(r.path)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(raw, []byte("test-password-strong")) || bytes.Contains(raw, []byte(c.Value)) {
		t.Fatal("secret stored in clear")
	}
	if e = bcrypt.CompareHashAndPassword([]byte(r.data.Users[0].Password), []byte("test-password-strong")); e != nil {
		t.Fatal(e)
	}
	reopened, e := openUsers(r.path)
	if e != nil {
		t.Fatal(e)
	}
	w = userReq(userTestHandler(reopened), "GET", "/api/session", "", c, "", nil)
	if w.Code != 200 {
		t.Fatal("restart lost session")
	}
	w = userReq(h, "POST", "/api/auth/logout", "", c, csrf, map[string]string{})
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	w = userReq(h, "GET", "/api/session", "", c, "", nil)
	if w.Code != 401 {
		t.Fatal("logout kept session")
	}
}
func TestUsersAdministrationAndInvalidation(t *testing.T) {
	_, h := userTestApp(t)
	createTestUser(t, h, "admin", true)
	createTestUser(t, h, "operator", false)
	c, csrf := loginTestUser(t, h, "operator")
	w := userReq(h, "DELETE", "/api/users/admin", "root-secret", nil, "", nil)
	if w.Code != 409 {
		t.Fatal("last admin deleted")
	}
	w = userReq(h, "PUT", "/api/users/operator", "root-secret", nil, "", map[string]any{"name": "작업자", "disabled": true})
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	w = userReq(h, "GET", "/api/session", "", c, "", nil)
	if w.Code != 401 {
		t.Fatal("disabled user's session survived")
	}
	w = userReq(h, "POST", "/api/auth/login", "", nil, "", map[string]any{"username": "operator", "password": "test-password-strong"})
	if w.Code != 401 {
		t.Fatal("disabled user logged in")
	}
	w = userReq(h, "PUT", "/api/users/operator", "root-secret", nil, "", map[string]any{"name": "작업자"})
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	c, csrf = loginTestUser(t, h, "operator")
	w = userReq(h, "POST", "/api/auth/password", "", c, csrf, map[string]string{"current_password": "test-password-strong", "new_password": "another-strong-password"})
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	w = userReq(h, "GET", "/api/session", "", c, "", nil)
	if w.Code != 401 {
		t.Fatal("password change kept session")
	}
	w = userReq(h, "GET", "/api/users", "root-secret", nil, "", nil)
	if strings.Contains(w.Body.String(), "password") || strings.Contains(w.Body.String(), "$2a$") {
		t.Fatal("hash exposed")
	}
}
func TestLoginValidationAndThrottle(t *testing.T) {
	_, h := userTestApp(t)
	createTestUser(t, h, "admin", true)
	w := userReq(h, "POST", "/api/users", "root-secret", nil, "", map[string]any{"username": "admin", "name": "duplicate", "password": "test-password-strong"})
	if w.Code != 409 {
		t.Fatal("duplicate allowed")
	}
	w = userReq(h, "POST", "/api/users", "root-secret", nil, "", map[string]any{"username": "short", "name": "short", "password": "weak"})
	if w.Code != 400 {
		t.Fatal("weak password allowed")
	}
	for i := 0; i < 11; i++ {
		w = userReq(h, "POST", "/api/auth/login", "", nil, "", map[string]string{"username": "missing", "password": "wrong"})
		expected := 401
		if i == 10 {
			expected = 429
		}
		if w.Code != expected {
			t.Fatalf("attempt %d got %d", i, w.Code)
		}
	}
	w = userReq(h, "GET", "/api/auth/status", "", nil, "", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "false") {
		t.Fatal("anonymous status")
	}
}
