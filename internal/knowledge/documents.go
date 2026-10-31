// Package knowledge provides an optional, rebuildable index of verified knowledge.
package knowledge

import (
	"crypto/sha256"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"kiki-incident-ai/internal/core"
)

type Document struct {
	ID         string    `json:"id"`
	IncidentID string    `json:"incident_id"`
	Version    int       `json:"version"`
	Title      string    `json:"title"`
	Host       string    `json:"host"`
	Unit       string    `json:"unit"`
	Text       string    `json:"text"`
	Resolution string    `json:"resolution"`
	VerifiedAt time.Time `json:"verified_at"`
	SourceURL  string    `json:"source_url"`
}

var secretAssignment = regexp.MustCompile(`(?i)(password|passwd|pwd|token|api[_-]?key|secret|authorization|비밀번호|암호)\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;]+)`)
var bearer = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9+/_.=:-]+`)
var credentialURL = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/@]+:[^\s/@]+@`)
var knownToken = regexp.MustCompile(`\b(kia_[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b`)

// Redact is defense in depth, not a replacement for reviewing approved KB text.
func Redact(text string) string {
	if strings.Contains(text, "-----BEGIN ") && strings.Contains(text, "PRIVATE KEY-----") {
		return "[개인 키가 포함된 내용 제외]"
	}
	text = credentialURL.ReplaceAllString(text, "${1}[가림]@")
	text = bearer.ReplaceAllString(text, "$1 [가림]")
	text = secretAssignment.ReplaceAllString(text, "$1=[가림]")
	return knownToken.ReplaceAllString(text, "[토큰 가림]")
}

// Documents never indexes raw logs, unverified diagnoses or command output.
func Documents(incidents []core.Incident) []Document {
	out := []Document{}
	for _, v := range incidents {
		i := core.RAGKnowledgeIndex(v)
		if v.Status != "resolved" || i < 0 {
			continue
		}
		out = append(out, DocumentForFeedback(v, i))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// DocumentForFeedback also lets administrators preview an ineligible historical version.
// Callers must check the feedback index; Documents alone controls retrieval eligibility.
func DocumentForFeedback(v core.Incident, i int) Document {
	f := v.Feedback[i]
	title, host, unit := Redact(v.Title), Redact(v.Host), Redact(v.Unit)
	resolution := Redact(f.Resolution)
	id := fmt.Sprintf("%s:%d", v.ID, i+1)
	return Document{ID: id, IncidentID: v.ID, Version: i + 1, Title: title, Host: host, Unit: unit, Resolution: resolution, Text: title + "\n서비스: " + unit + "\n검증된 해결: " + resolution, VerifiedAt: f.At, SourceURL: "/?knowledge=" + url.QueryEscape(id) + "#knowledge"}
}

type chunk struct {
	ID, Hash string
	Index    int
	Text     string
	Document Document
}

func chunks(doc Document, profile string) []chunk {
	// Short overlapping Unicode chunks suit small multilingual embedding models.
	runes := []rune(doc.Text)
	out := []chunk{}
	for start, index := 0, 0; start < len(runes); index++ {
		end := start + 120
		if end > len(runes) {
			end = len(runes)
		}
		text := string(runes[start:end])
		hash := fmt.Sprintf("%x", sha256.Sum256([]byte(doc.ID+"\n"+doc.Host+"\n"+doc.Unit+"\n"+doc.VerifiedAt.UTC().Format(time.RFC3339Nano)+"\n"+text)))
		raw := sha256.Sum256([]byte(profile + "\n" + doc.ID + fmt.Sprint(index) + hash))
		id := fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
		out = append(out, chunk{ID: id, Hash: hash, Index: index, Text: text, Document: doc})
		if end == len(runes) {
			break
		}
		start = end - 24
	}
	return out
}
