package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"kiki-incident-ai/internal/collector"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/investigator"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "incident:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: incident <collect|collect-gatewayd|push|normalize|correlate|list|show|retrieve|diagnose|approve|act|verify|learn|investigate>")
	}
	path := os.Getenv("INCIDENT_DATA")
	if path == "" {
		path = "data/incidents.json"
	}
	s, err := core.Open(path)
	if err != nil {
		return err
	}
	printJSON := func(v any) error { return json.NewEncoder(os.Stdout).Encode(v) }
	switch args[0] {
	case "push":
		fs := flag.NewFlagSet("push", flag.ContinueOnError)
		server := fs.String("server", os.Getenv("INCIDENT_SERVER_URL"), "incident server origin")
		host := fs.String("host", os.Getenv("INCIDENT_NODE_HOST"), "node hostname")
		source := fs.String("source", "journal-push", "source name")
		allowHTTP := fs.Bool("allow-http", os.Getenv("INCIDENT_PUSH_ALLOW_HTTP") == "1", "allow HTTP on isolated lab network")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *server == "" {
			return fmt.Errorf("--server or INCIDENT_SERVER_URL is required")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		defer cancel()
		return collector.Push(ctx, &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, *server, os.Getenv("INCIDENT_API_TOKEN"), *host, *source, os.Stdin, *allowHTTP)
	case "collect", "investigate":
		fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
		host := fs.String("host", "localhost", "source host")
		source := fs.String("source", "file", "source name")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var r io.Reader = os.Stdin
		if fs.NArg() > 0 {
			f, err := os.Open(fs.Arg(0))
			if err != nil {
				return err
			}
			defer f.Close()
			r = f
		}
		n, err := s.Ingest(r, *source, *host, 10000)
		if err != nil {
			return err
		}
		created, err := s.Correlate()
		if err != nil {
			return err
		}
		return printJSON(map[string]int{"events": n, "incidents_created": created})
	case "collect-gatewayd":
		fs := flag.NewFlagSet("collect-gatewayd", flag.ContinueOnError)
		gatewayURL := fs.String("url", "", "gatewayd HTTP(S) origin")
		unit := fs.String("unit", "", "systemd unit filter")
		host := fs.String("host", "unknown", "fallback host")
		limit := fs.Int("limit", 500, "maximum recent entries (1..10000)")
		allowHTTP := fs.Bool("allow-http", false, "allow remote plaintext HTTP on an isolated lab network")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *gatewayURL == "" {
			return fmt.Errorf("--url is required")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		body, source, err := (collector.Gatewayd{AllowRemoteHTTP: *allowHTTP}).Fetch(ctx, *gatewayURL, *unit, *limit)
		if err != nil {
			return err
		}
		var n int
		if *host == "unknown" {
			n, err = s.Ingest(bytes.NewReader(body), source, *host, *limit)
		} else {
			n, err = s.IngestGateway(bytes.NewReader(body), source, *host, *limit)
		}
		if err != nil {
			return err
		}
		created, err := s.Correlate()
		if err != nil {
			return err
		}
		return printJSON(map[string]int{"events": n, "incidents_created": created})
	case "normalize":
		if len(args) < 2 {
			return fmt.Errorf("normalize requires a log line")
		}
		return printJSON(core.Normalize(strings.Join(args[1:], " "), "cli", "localhost", time.Now().UTC()))
	case "correlate":
		n, err := s.Correlate()
		if err != nil {
			return err
		}
		return printJSON(map[string]int{"created": n})
	case "list":
		return printJSON(s.List())
	case "show":
		if len(args) < 2 {
			return fmt.Errorf("show requires an incident ID")
		}
		v, ok := s.Get(args[1])
		if !ok {
			return os.ErrNotExist
		}
		return printJSON(v)
	case "retrieve":
		if len(args) < 2 {
			return fmt.Errorf("retrieve requires an incident ID")
		}
		v, err := s.Retrieve(args[1])
		if err != nil {
			return err
		}
		return printJSON(v)
	case "diagnose":
		if len(args) < 2 {
			return fmt.Errorf("diagnose requires an incident ID")
		}
		v, err := s.Diagnose(args[1])
		if err != nil {
			return err
		}
		if endpoint := os.Getenv("INCIDENT_LLM_URL"); endpoint != "" {
			related, _ := s.Retrieve(v.ID)
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			if diagnosis, llmErr := (investigator.Client{Endpoint: endpoint, Model: os.Getenv("INCIDENT_LLM_MODEL"), APIKey: os.Getenv("INCIDENT_LLM_API_KEY")}).Diagnose(ctx, v, related); llmErr == nil {
				v, err = s.SetDiagnosis(v.ID, diagnosis)
				if err != nil {
					return err
				}
			} else {
				fmt.Fprintln(os.Stderr, "incident: local LLM unavailable; rule-based diagnosis retained:", llmErr)
			}
		}
		return printJSON(v)
	case "approve":
		if len(args) < 3 {
			return fmt.Errorf("approve requires incident ID and engineer")
		}
		return s.Approve(args[1], args[2])
	case "act":
		return fmt.Errorf("execution is not available in v0.1; review the action proposal and use approve through the API")
	case "verify":
		fs := flag.NewFlagSet("verify", flag.ContinueOnError)
		engineer := fs.String("engineer", "", "engineer name")
		result := fs.String("result", "", "manually verified result")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("verify requires one incident ID")
		}
		return s.Learn(fs.Arg(0), *engineer, *result, true)
	case "learn":
		fs := flag.NewFlagSet("learn", flag.ContinueOnError)
		engineer := fs.String("engineer", "", "engineer name")
		resolution := fs.String("resolution", "", "resolution")
		verified := fs.Bool("verified", false, "resolution verified")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return fmt.Errorf("learn requires an incident ID")
		}
		return s.Learn(fs.Arg(0), *engineer, *resolution, *verified)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}
