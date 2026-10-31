package adminmail

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type senderFunc func(context.Context, Event) (Receipt, error)

func (f senderFunc) Send(c context.Context, e Event) (Receipt, error) { return f(c, e) }
func testEvent() Event {
	return Event{ID: "notice-test-1", Kind: "integration_test", State: "awaiting_approval"}
}
func TestAdminMailProtocolWhitelist(t *testing.T) {
	e := testEvent()
	if e.Validate() != nil {
		t.Fatal("valid test rejected")
	}
	if e.Canonical("1792320000") != "incident-admin-mail-v1\n1792320000\nnotice-test-1\nintegration_test\n\n\nawaiting_approval" {
		t.Fatal("canonical mismatch")
	}
	for _, e := range []Event{{ID: "bad\nsubject", Kind: "integration_test", State: "awaiting_approval"}, {ID: "test", Kind: "integration_test", ProfileID: "real", State: "awaiting_approval"}, {ID: "test", Kind: "service_observation", State: "awaiting_approval"}, {ID: "test", Kind: "integration_test", State: "approved"}} {
		if e.Validate() == nil {
			t.Fatal("unsafe event accepted")
		}
	}
}
func TestAdminMailOutboxDurableConcurrentDedupAndNoApproval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notices.json")
	b, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	event := testEvent()
	if _, e = b.Enqueue(event); e != nil {
		t.Fatal(e)
	}
	var calls atomic.Int32
	sender := senderFunc(func(_ context.Context, e Event) (Receipt, error) {
		calls.Add(1)
		return Receipt{EventID: e.ID, MailStatus: "accepted", AcceptedAt: time.Now().UTC().Format(time.RFC3339Nano)}, nil
	})
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = b.Deliver(context.Background(), event.ID, sender) }()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal(calls.Load())
	}
	b, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	n, e := b.Deliver(context.Background(), event.ID, sender)
	if e != nil || n.MailStatus != "accepted" || n.ReviewStatus != "awaiting_approval" || n.ExecutionAllowed || n.DeliveryConfirmed || n.Recipient != "tang@dustbox.kr" || calls.Load() != 1 {
		t.Fatal(n, e, calls.Load())
	}
	altered := event
	altered.Kind = "service_observation"
	altered.ProfileID = "p"
	altered.ObservationID = "o"
	if _, e = b.Enqueue(altered); e == nil {
		t.Fatal("identity conflict accepted")
	}
}
func TestAdminMailUnknownAndCrashDoNotResend(t *testing.T) {
	for _, crash := range []bool{false, true} {
		t.Run(map[bool]string{false: "transport", true: "crash"}[crash], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "notices.json")
			b, _ := Open(path)
			event := testEvent()
			n, _ := b.Enqueue(event)
			var count atomic.Int32
			sender := senderFunc(func(context.Context, Event) (Receipt, error) {
				count.Add(1)
				return Receipt{}, errors.New("private upstream detail")
			})
			if crash {
				b.mu.Lock()
				n.MailStatus = "sending"
				_ = b.update(event.ID, n)
				b.mu.Unlock()
			} else {
				_, _ = b.Deliver(context.Background(), event.ID, sender)
			}
			b, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			n, _ = b.Deliver(context.Background(), event.ID, sender)
			if n.MailStatus != "unknown" || n.ExecutionAllowed || n.DeliveryConfirmed || !crash && count.Load() != 1 || crash && count.Load() != 0 {
				t.Fatal(n, count.Load())
			}
			raw, _ := os.ReadFile(path)
			if strings.Contains(string(raw), "private upstream") {
				t.Fatal("raw error persisted")
			}
		})
	}
}
func TestAdminMailRelaySignsAndDoesNotFollowRedirects(t *testing.T) {
	key := strings.Repeat("ab", 32)
	file := filepath.Join(t.TempDir(), "key")
	_ = os.WriteFile(file, []byte(key), 0600)
	var followed atomic.Int32
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/integrations/incident-mail" {
			followed.Add(1)
			return
		}
		var e Event
		if json.NewDecoder(r.Body).Decode(&e) != nil {
			t.Error("invalid event")
		}
		if r.Header.Get("X-Incident-Mail-Signature") != e.Signature(r.Header.Get("X-Incident-Mail-Timestamp"), []byte(key)) {
			t.Error("signature mismatch")
		}
		if e.ID == "redirect" {
			http.Redirect(w, r, server.URL+"/leak", 302)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Receipt{EventID: e.ID, MailStatus: "accepted", AcceptedAt: time.Now().UTC().Format(time.RFC3339Nano)})
	}))
	defer server.Close()
	relay := Relay{URL: server.URL + RelayPath, KeyFile: file}
	receipt, e := relay.Send(context.Background(), testEvent())
	if e != nil || receipt.MailStatus != "accepted" || receipt.DeliveryConfirmed {
		t.Fatal(receipt, e)
	}
	event := testEvent()
	event.ID = "redirect"
	if _, e = relay.Send(context.Background(), event); e == nil || followed.Load() != 0 {
		t.Fatal("redirect followed")
	}
}
func TestAdminMailRejectsInsecureConfigurationAndFalseDelivery(t *testing.T) {
	for _, url := range []string{"http://remote.example/api/integrations/incident-mail", "https://user:pass@example.com/api/integrations/incident-mail", "https://example.com/wrong", "https://example.com/api/integrations/incident-mail?token=x"} {
		if (Relay{URL: url, KeyFile: "/key"}).Validate() == nil {
			t.Fatal("unsafe URL", url)
		}
	}
	key := filepath.Join(t.TempDir(), "key")
	_ = os.WriteFile(key, []byte("short"), 0600)
	if (Relay{URL: "https://example.com" + RelayPath, KeyFile: key}).CheckConfiguration() == nil {
		t.Fatal("weak key allowed")
	}
	_ = os.WriteFile(key, []byte(strings.Repeat("ab", 32)), 0600)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Receipt{EventID: testEvent().ID, MailStatus: "accepted", DeliveryConfirmed: true})
	}))
	defer server.Close()
	if _, e := (Relay{URL: server.URL + RelayPath, KeyFile: key}).Send(context.Background(), testEvent()); e == nil {
		t.Fatal("false inbox claim accepted")
	}
}
