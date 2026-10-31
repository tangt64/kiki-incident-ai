package service

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kiki-incident-ai/internal/core"
)

func TestControllerHTTPProbesDoNotFollowRedirectsExposeBodiesOrTrustInvalidTLS(t *testing.T) {
	targetCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/target", 302)
		case "/target":
			targetCalls++
		case "/bad":
			w.WriteHeader(503)
		default:
			w.WriteHeader(204)
		}
		w.Write([]byte("secret-response-body"))
	}))
	defer server.Close()
	for _, tt := range []struct {
		path, state string
		code        int
	}{{"/ok", "passed", 204}, {"/bad", "failed", 503}, {"/redirect", "failed", 302}} {
		v := ControllerProbe(context.Background(), core.ServiceCheck{Kind: "http", From: "controller", Address: server.URL + tt.path, TimeoutSeconds: 1})
		if v.State != tt.state || v.HTTPStatus != tt.code || strings.Contains(v.Detail, "secret") {
			t.Fatal(v)
		}
	}
	if targetCalls != 0 {
		t.Fatal("redirect followed")
	}
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tls.Close()
	if v := ControllerProbe(context.Background(), core.ServiceCheck{Kind: "http", From: "controller", Address: tls.URL, TimeoutSeconds: 1}); v.State != "failed" {
		t.Fatal("invalid TLS accepted", v)
	}
}
func TestControllerTCPProbeAndCancellation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	c := core.ServiceCheck{Kind: "tcp", From: "controller", Address: listener.Addr().String(), TimeoutSeconds: 1}
	if v := ControllerProbe(context.Background(), c); v.State != "passed" {
		t.Fatal(v)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if v := ControllerProbe(ctx, c); v.State != "failed" {
		t.Fatal(v)
	}
	c.From = "node"
	if v := ControllerProbe(context.Background(), c); v.State != "unknown" {
		t.Fatal(v)
	}
}
