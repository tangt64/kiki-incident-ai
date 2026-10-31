package service

import (
	"context"
	"net"
	"net/http"
	"time"

	"kiki-incident-ai/internal/core"
)

// Probes neither follow redirects nor use ambient HTTP proxies. Response bodies
// and authentication material are never collected as observation evidence.
func ControllerProbe(ctx context.Context, check core.ServiceCheck) core.ServiceCheckResult {
	v := core.ServiceCheckResult{Kind: check.Kind, From: check.From, State: "unknown", At: time.Now().UTC()}
	if check.From != "controller" || check.TimeoutSeconds < 1 || check.TimeoutSeconds > 30 {
		return v
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(check.TimeoutSeconds)*time.Second)
	defer cancel()
	switch check.Kind {
	case "http":
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, check.Address, nil)
		if err != nil {
			v.Detail = "invalid HTTP probe"
			return v
		}
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.Proxy = nil
		transport.DisableKeepAlives = true
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		response, err := client.Do(req)
		if err != nil {
			v.State = "failed"
			v.Detail = "HTTP/TLS connection failed"
			return v
		}
		response.Body.Close()
		v.HTTPStatus = response.StatusCode
		v.State = "failed"
		v.Detail = "HTTP status outside 200..299"
		if response.StatusCode >= 200 && response.StatusCode <= 299 {
			v.State = "passed"
			v.Detail = "HTTP response headers received"
		}
	case "tcp":
		connection, err := (&net.Dialer{}).DialContext(ctx, "tcp", check.Address)
		v.State = "failed"
		v.Detail = "TCP connection failed"
		if err == nil {
			connection.Close()
			v.State = "passed"
			v.Detail = "TCP connection established"
		}
	}
	return v
}
