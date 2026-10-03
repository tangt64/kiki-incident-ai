package main

import (
	"context"
	"kiki-incident-ai/internal/core"
	"net/http"
	"testing"
	"time"
)

func TestMonitoringReadsDoNotSerializeDifferentNodes(t *testing.T) {
	store, err := core.Open(t.TempDir() + "/nodes.json")
	if err != nil {
		t.Fatal(err)
	}
	store.RegisterNode("node-1", "192.0.2.1")
	store.RegisterNode("node-2", "192.0.2.2")
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	c := registerMonitoringLive(http.NewServeMux(), store, nil, "admin", func(ctx context.Context, address string, _ sshCredential, _ ...string) ([]byte, error) {
		if address == "192.0.2.1" {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return []byte(`{}`), nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go c.read(ctx, "node-1")
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("first read never started")
	}
	finished := make(chan error, 1)
	go func() { _, err := c.read(ctx, "node-2"); finished <- err }()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("unrelated node blocked by first node")
	}
}

func TestMonitoringVerificationBypassesDashboardCache(t *testing.T) {
	store, err := core.Open(t.TempDir() + "/nodes.json")
	if err != nil {
		t.Fatal(err)
	}
	store.RegisterNode("node-1", "192.0.2.1")
	calls := 0
	c := registerMonitoringLive(http.NewServeMux(), store, nil, "admin", func(context.Context, string, sshCredential, ...string) ([]byte, error) {
		calls++
		return []byte(`{}`), nil
	})
	c.read(context.Background(), "node-1")
	c.read(context.Background(), "node-1")
	if calls != 1 {
		t.Fatal("dashboard cache not used")
	}
	c.readSource(context.Background(), "node-1", true)
	if calls != 2 {
		t.Fatal("verification used old cache")
	}
}
