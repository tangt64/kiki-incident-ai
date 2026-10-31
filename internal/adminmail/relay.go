package adminmail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const RelayPath = "/api/integrations/incident-mail"

var keyPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

type Receipt struct {
	EventID           string `json:"event_id"`
	MailStatus        string `json:"mail_status"`
	AcceptedAt        string `json:"accepted_at,omitempty"`
	DeliveryConfirmed bool   `json:"delivery_confirmed"`
}

type Relay struct {
	URL, KeyFile string
	Client       *http.Client
	Now          func() time.Time
}

func (r Relay) CheckConfiguration() error {
	if e := r.Validate(); e != nil {
		return e
	}
	_, e := readKey(r.KeyFile)
	return e
}

func (r Relay) Validate() error {
	u, e := url.Parse(r.URL)
	if e != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != RelayPath || u.Host == "" {
		return errors.New("invalid mail relay URL")
	}
	loopback := u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" || u.Hostname() == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return errors.New("mail relay requires TLS")
	}
	if !filepath.IsAbs(r.KeyFile) {
		return errors.New("absolute dedicated relay key file required")
	}
	return nil
}

func readKey(path string) ([]byte, error) {
	s, e := os.Lstat(path)
	if e != nil || !s.Mode().IsRegular() || s.Size() > 128 || runtime.GOOS != "windows" && s.Mode().Perm()&0077 != 0 {
		return nil, errors.New("private relay key unavailable")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return nil, errors.New("private relay key unavailable")
	}
	b = bytes.TrimSpace(b)
	if !keyPattern.Match(b) {
		return nil, errors.New("dedicated 32-byte hex relay key required")
	}
	return b, nil
}

func (r Relay) Send(ctx context.Context, event Event) (Receipt, error) {
	if e := r.Validate(); e != nil {
		return Receipt{}, e
	}
	if e := event.Validate(); e != nil {
		return Receipt{}, e
	}
	key, e := readKey(r.KeyFile)
	if e != nil {
		return Receipt{}, e
	}
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	timestamp := strconv.FormatInt(now().Unix(), 10)
	body, _ := json.Marshal(event)
	req, e := http.NewRequestWithContext(ctx, "POST", r.URL, bytes.NewReader(body))
	if e != nil {
		return Receipt{}, errors.New("invalid relay request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Incident-Mail-Timestamp", timestamp)
	req.Header.Set("X-Incident-Mail-Signature", event.Signature(timestamp, key))
	client := &http.Client{Timeout: 25 * time.Second}
	if r.Client != nil {
		copy := *r.Client
		client = &copy
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, e := client.Do(req)
	if e != nil {
		return Receipt{}, errors.New("relay delivery outcome unknown")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 && resp.StatusCode != 202 {
		return Receipt{}, errors.New("relay rejected notice; no automatic retry")
	}
	if !strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
		return Receipt{}, errors.New("invalid relay receipt")
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 8193))
	if e != nil || len(b) > 8192 {
		return Receipt{}, errors.New("invalid relay receipt")
	}
	var receipt Receipt
	if json.Unmarshal(b, &receipt) != nil || receipt.EventID != event.ID || receipt.DeliveryConfirmed {
		return Receipt{}, errors.New("invalid relay receipt")
	}
	if receipt.MailStatus != "accepted" && receipt.MailStatus != "unknown" && receipt.MailStatus != "processing" {
		return Receipt{}, errors.New("invalid relay status")
	}
	if receipt.MailStatus == "accepted" {
		t, e := time.Parse(time.RFC3339Nano, receipt.AcceptedAt)
		if e != nil || t.After(now().Add(time.Minute)) {
			return Receipt{}, errors.New("invalid relay timestamp")
		}
	}
	return receipt, nil
}
