package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Use real TCP: manually cancelling a request context bypasses net/http's
// unread-body handling and cannot reproduce the browser's POST {} disconnect.
func TestInspectionTCPDisconnectReleasesAdmission(t *testing.T) {
	for _, phase := range []string{"queued", "executing"} {
		for _, body := range []string{"empty", "json", "chunked-json"} {
			t.Run(phase+"/"+body, func(t *testing.T) {
				o, p := newPodmanTestObserver(t)
				entered, stopped := make(chan struct{}), make(chan error, 1)
				var calls atomic.Int32
				o.remote = func(ctx context.Context, _ string, _ sshCredential, _ ...string) ([]byte, error) {
					calls.Add(1)
					close(entered)
					<-ctx.Done()
					stopped <- ctx.Err()
					return nil, ctx.Err()
				}
				mux := http.NewServeMux()
				registerServiceProfiles(mux, o.store, testAnalysisQueue(t, o.store), o)
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: "operator"})))
				}))
				defer server.Close()
				if phase == "queued" {
					one, _ := o.acquireObservation(context.Background(), "held-one", false, nil)
					two, _ := o.acquireObservation(context.Background(), "held-two", false, nil)
					defer one()
					defer two()
				}
				conn, err := net.DialTimeout("tcp", strings.TrimPrefix(server.URL, "http://"), 3*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
				payload := "Content-Length: 0\r\n\r\n"
				if body == "json" {
					payload = "Content-Length: 2\r\n\r\n{}"
				}
				if body == "chunked-json" {
					payload = "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
				}
				_, err = fmt.Fprintf(conn, "POST /api/service-profiles/%s/inspect HTTP/1.1\r\nHost: local.test\r\nContent-Type: application/json\r\n%s", p.ID, payload)
				if err != nil {
					t.Fatal(err)
				}
				if phase == "queued" {
					awaitObservationWaiters(t, o, 1)
				} else {
					select {
					case <-entered:
					case <-time.After(3 * time.Second):
						t.Fatal("collector did not enter")
					}
				}
				conn.Close()
				if phase == "queued" {
					awaitObservationWaiters(t, o, 0)
					if calls.Load() != 0 {
						t.Fatal("disconnected queued request dispatched SSH")
					}
				} else {
					select {
					case err := <-stopped:
						if !errors.Is(err, context.Canceled) {
							t.Fatal(err)
						}
					case <-time.After(3 * time.Second):
						t.Fatal("collector context did not cancel after TCP disconnect")
					}
					deadline := time.Now().Add(3 * time.Second)
					for {
						o.mu.Lock()
						active := len(o.active)
						o.mu.Unlock()
						if active == 0 {
							break
						}
						if time.Now().After(deadline) {
							t.Fatal("disconnected collector leaked admission")
						}
						time.Sleep(time.Millisecond)
					}
				}
			})
		}
	}
}

func TestInspectionOversizedBodyDoesNotEnterAdmission(t *testing.T) {
	o, p := newPodmanTestObserver(t)
	mux := http.NewServeMux()
	registerServiceProfiles(mux, o.store, testAnalysisQueue(t, o.store), o)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: "operator"})))
	}))
	defer server.Close()
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Post(server.URL+"/api/service-profiles/"+p.ID+"/inspect", "application/json", strings.NewReader(strings.Repeat(" ", 4097)))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	io.Copy(io.Discard, response.Body)
	if response.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("body status=%d", response.StatusCode)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.slots) != 0 || len(o.waiting) != 0 || o.queuedAdmissions != 0 {
		t.Fatal("oversized body entered admission")
	}
	if len(o.store.ServiceObservations(p.ID, 100)) != 0 {
		t.Fatal("oversized body persisted observation")
	}
}

func TestInspectionIncompleteBodyTimesOutBeforeAdmission(t *testing.T) {
	o, p := newPodmanTestObserver(t)
	mux := http.NewServeMux()
	registerServiceProfiles(mux, o.store, testAnalysisQueue(t, o.store), o)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, issuedToken{Role: "operator"})))
	}))
	defer server.Close()
	conn, err := net.DialTimeout("tcp", strings.TrimPrefix(server.URL, "http://"), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	started := time.Now()
	_, err = fmt.Fprintf(conn, "POST /api/service-profiles/%s/inspect HTTP/1.1\r\nHost: local.test\r\nContent-Length: 2\r\n\r\n{", p.ID)
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusRequestTimeout || time.Since(started) < 4*time.Second {
		t.Fatalf("incomplete body status=%d elapsed=%s", response.StatusCode, time.Since(started))
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.slots) != 0 || len(o.waiting) != 0 || o.queuedAdmissions != 0 {
		t.Fatal("incomplete body entered admission")
	}
	if len(o.store.ServiceObservations(p.ID, 100)) != 0 {
		t.Fatal("incomplete body persisted observation")
	}
}
