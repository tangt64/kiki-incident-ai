package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGatewaydFetch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/entries" || r.URL.Query().Get("_SYSTEMD_UNIT") != "nginx.service" {
			t.Errorf("unexpected path or unit: %s", r.URL.String())
		}
		if r.Header.Get("Accept") != "application/json" || r.Header.Get("Range") != "entries=:-2:2" {
			t.Errorf("unexpected headers: %+v", r.Header)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte("{\"MESSAGE\":\"nginx failed\",\"__CURSOR\":\"s=1\"}\n"))
	}))
	defer server.Close()
	body, source, err := (Gatewayd{}).Fetch(context.Background(), server.URL, "nginx.service", 2)
	if err != nil || !strings.Contains(string(body), "nginx failed") || !strings.HasPrefix(source, "gatewayd:") {
		t.Fatalf("fetch: body=%q source=%q err=%v", body, source, err)
	}
}

func TestGatewaydRejectsUnexpectedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>login</html>"))
	}))
	defer server.Close()
	if _, _, err := (Gatewayd{}).Fetch(context.Background(), server.URL, "", 10); err == nil {
		t.Fatal("expected content type error")
	}
	if _, _, err := (Gatewayd{}).Fetch(context.Background(), "http://example.com", "", 10); err == nil {
		t.Fatal("expected remote HTTP rejection")
	}
}
