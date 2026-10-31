package adminmail

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"
)

type Notice struct {
	Event             Event     `json:"event"`
	CreatedAt         time.Time `json:"created_at"`
	MailStatus        string    `json:"mail_status"`
	ReviewStatus      string    `json:"review_status"`
	AcceptedAt        string    `json:"accepted_at,omitempty"`
	Recipient         string    `json:"recipient"`
	ExecutionAllowed  bool      `json:"execution_allowed"`
	DeliveryConfirmed bool      `json:"delivery_confirmed"`
}

type Sender interface {
	Send(context.Context, Event) (Receipt, error)
}
type Outbox struct {
	mu    sync.Mutex
	path  string
	items map[string]Notice
}

func Open(path string) (*Outbox, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("absolute outbox path required")
	}
	b := &Outbox{path: path, items: map[string]Notice{}}
	s, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return b, nil
	}
	if e != nil || !s.Mode().IsRegular() || s.Size() > 4<<20 || runtime.GOOS != "windows" && s.Mode().Perm()&0077 != 0 {
		return nil, errors.New("private notice outbox unavailable")
	}
	raw, e := os.ReadFile(path)
	if e != nil || json.Unmarshal(raw, &b.items) != nil {
		return nil, errors.New("invalid notice outbox")
	}
	for id, n := range b.items {
		if id != n.Event.ID || n.Event.Validate() != nil || n.Recipient != "tang@dustbox.kr" || n.ExecutionAllowed || n.DeliveryConfirmed {
			return nil, errors.New("invalid saved notice")
		}
		if n.MailStatus == "sending" {
			n.MailStatus = "unknown"
			b.items[id] = n
		}
	}
	if e = b.save(b.items); e != nil {
		return nil, e
	}
	return b, nil
}

func (b *Outbox) save(items map[string]Notice) error {
	raw, e := json.MarshalIndent(items, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(b.path), ".admin-notice-*")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(raw)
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
	return os.Rename(name, b.path)
}

func (b *Outbox) update(id string, n Notice) error {
	items := make(map[string]Notice, len(b.items)+1)
	for k, v := range b.items {
		items[k] = v
	}
	items[id] = n
	if e := b.save(items); e != nil {
		return e
	}
	b.items = items
	return nil
}

func ID(parts ...string) string {
	raw, _ := json.Marshal(parts)
	h := sha256.Sum256(raw)
	return "notice-" + hex.EncodeToString(h[:16])
}

func (b *Outbox) Enqueue(event Event) (Notice, error) {
	if e := event.Validate(); e != nil {
		return Notice{}, e
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if n, ok := b.items[event.ID]; ok {
		if n.Event != event {
			return Notice{}, errors.New("notice identity conflict")
		}
		return n, nil
	}
	if len(b.items) >= 2000 {
		return Notice{}, errors.New("notice outbox full; administrator review required")
	}
	n := Notice{Event: event, CreatedAt: time.Now().UTC(), MailStatus: "queued", ReviewStatus: "awaiting_approval", Recipient: "tang@dustbox.kr"}
	return n, b.update(event.ID, n)
}

func (b *Outbox) List() []Notice {
	b.mu.Lock()
	defer b.mu.Unlock()
	items := make([]Notice, 0, len(b.items))
	for _, v := range b.items {
		items = append(items, v)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt.After(items[j].CreatedAt) })
	return items
}

// Delivery never creates an approval grant or invokes a recovery engine.
// A crash or ambiguous send is held for review, not blindly resent.
func (b *Outbox) Deliver(ctx context.Context, id string, sender Sender) (Notice, error) {
	b.mu.Lock()
	n, ok := b.items[id]
	if !ok {
		b.mu.Unlock()
		return Notice{}, errors.New("notice not found")
	}
	if n.MailStatus != "queued" {
		b.mu.Unlock()
		return n, nil
	}
	n.MailStatus = "sending"
	if e := b.update(id, n); e != nil {
		b.mu.Unlock()
		return n, e
	}
	b.mu.Unlock()
	receipt, sendErr := sender.Send(ctx, n.Event)
	b.mu.Lock()
	defer b.mu.Unlock()
	n = b.items[id]
	n.MailStatus = "unknown"
	if sendErr == nil && receipt.EventID == id && receipt.MailStatus == "accepted" && !receipt.DeliveryConfirmed {
		n.MailStatus = "accepted"
		n.AcceptedAt = receipt.AcceptedAt
	}
	if e := b.update(id, n); e != nil {
		return n, e
	}
	return n, sendErr
}

func (b *Outbox) Retire(id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, ok := b.items[id]
	if !ok {
		return errors.New("notice not found")
	}
	n.ReviewStatus = "no_longer_current"
	return b.update(id, n)
}
