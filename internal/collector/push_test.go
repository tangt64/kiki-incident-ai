package collector

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPushJournal(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/collect" || r.URL.Query().Get("host") != "kiki-node-03" || r.URL.Query().Get("source") != "journal-push" || r.Header.Get("X-Incident-Token") != "secret" {
			t.Errorf("unexpected request: %s", r.URL)
		}
		b, _ := io.ReadAll(r.Body)
		if string(b) != "journal line\n" {
			t.Errorf("body = %q", b)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"events":1,"incidents_created":1}`))
	}))
	defer server.Close()
	if err := Push(context.Background(), nil, server.URL, "secret", "kiki-node-03", "journal-push", strings.NewReader("journal line\n"), false); err != nil {
		t.Fatal(err)
	}
}

func TestPushRejectsRemoteHTTP(t *testing.T) {
	err := Push(context.Background(), nil, "http://192.0.2.4:8088", "secret", "node", "journal-push", strings.NewReader("x"), false)
	if err == nil {
		t.Fatal("remote HTTP accepted")
	}
}
