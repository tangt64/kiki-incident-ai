package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"kiki-incident-ai/internal/codegen"
	"kiki-incident-ai/internal/core"
	"kiki-incident-ai/internal/museumworker"
)

// 명시한 로컬 이미지와 새 임시 자료만 사용하는 Linux/WSL 통합 검사다.
func TestMuseumNativeIsolatedEngines(t *testing.T) {
	image := os.Getenv("INCIDENT_MUSEUM_NATIVE_TEST_IMAGE")
	if runtime.GOOS != "linux" || !museumImage.MatchString(image) {
		t.Skip("Linux·Podman과 INCIDENT_MUSEUM_NATIVE_TEST_IMAGE의 설치된 이미지 digest가 필요합니다")
	}
	dir := t.TempDir()
	known := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(known, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INCIDENT_MUSEUM_KNOWN_HOSTS_FILE", known)
	t.Setenv("INCIDENT_MUSEUM_DEFAULT_IDENTITY_FILE", "")
	t.Setenv("INCIDENT_MUSEUM_RUNNER_NETWORK", "none")
	store, err := core.Open(filepath.Join(dir, "nodes.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.RegisterNode("museum-native", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	s, err := openMuseum(filepath.Join(dir, "museum.json"), store, &sshCredentialStore{items: map[string]sshCredential{}}, &automationCodeService{})
	if err != nil {
		t.Fatal(err)
	}
	s.image, s.localTest = image, true
	if os.Getenv("INCIDENT_MUSEUM_NATIVE_TEST_BRIDGE") == "true" {
		socket := filepath.Join(dir, "worker.sock")
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- museumworker.Serve(ctx, socket, museumworker.Config{Root: s.work, Image: image, Network: "none"})
		}()
		t.Cleanup(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(15 * time.Second):
				t.Error("테스트 워커가 종료되지 않았습니다")
			}
		})
		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, err := os.Stat(socket); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("테스트 워커 소켓을 시작하지 못했습니다")
			}
			time.Sleep(10 * time.Millisecond)
		}
		s.workerSocket = socket
	}
	id := store.Nodes()[0].NodeID
	s.data.Inventories = []museumInventory{{ID: "fixture", Name: "격리 시험", Revision: 1, NodeIDs: []string{id}, Groups: []museumGroup{{Name: "web", NodeIDs: []string{id}}}}}
	fixtures := []struct {
		engine, entry string
		files         []codegen.ProjectFile
	}{
		{"shell", "main.sh", []codegen.ProjectFile{{Path: "main.sh", Content: "#!/bin/sh\nset -eu\nprintf native > /artifacts/marker\n"}}},
		{"ansible", "site.yml", []codegen.ProjectFile{{Path: "site.yml", Content: "- hosts: web\n  gather_facts: false\n  roles:\n    - fixture\n"}, {Path: "roles/fixture/tasks/main.yml", Content: "- ansible.builtin.copy:\n    dest: /artifacts/marker\n    content: native\n"}}},
		{"opentofu", "main.tf", []codegen.ProjectFile{{Path: "main.tf", Content: "resource \"terraform_data\" \"fixture\" {\n input = join(\"\", [for i in range(256) : \"" + strings.Repeat("x", 512) + "\"])\n}\n"}}},
	}
	for _, f := range fixtures {
		t.Run(f.engine, func(t *testing.T) {
			a, err := s.importVersion("", f.engine, "", f.engine, f.entry, "test", "test", f.files, 0)
			if err != nil {
				t.Fatal(err)
			}
			for i := range s.data.Assets {
				if s.data.Assets[i].ID == a.ID {
					s.data.Assets[i].Versions[0].Published = true
				}
			}
			template := museumTemplate{ID: museumID(), Name: f.engine, Revision: 1, AssetID: a.ID, AssetVersion: 1, InventoryID: "fixture", Workspace: f.engine}
			s.data.Templates = append(s.data.Templates, template)
			snapshot, err := s.snapshot(s.data, template.ID)
			if err != nil {
				t.Fatal(err)
			}
			job := museumJob{ID: museumID(), Snapshot: snapshot}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			check := func(mode string) []museumPlanChange {
				out, exit, changes, err := s.runNative(ctx, &job, mode)
				if err != nil || exit != 0 {
					t.Fatalf("%s: exit=%d err=%v\n%s", mode, exit, err, out)
				}
				return changes
			}
			changes := check("check")
			if f.engine == "opentofu" && (len(changes) != 1 || strings.Join(changes[0].Actions, ",") != "create") {
				t.Fatal("64 KiB를 넘는 Plan에서 변경 요약을 읽지 못했습니다", changes)
			}
			marker := filepath.Join(s.work, "jobs", job.ID, "artifacts", "marker")
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("점검에서 실행 산출물이 생성됐습니다")
			}
			check("execute")
			if f.engine != "opentofu" {
				b, err := os.ReadFile(marker)
				if err != nil || string(b) != "native" {
					t.Fatalf("실제 실행 산출물 누락: %v", err)
				}
			} else {
				job.ID = museumID()
				changes := check("check")
				if len(changes) != 1 || strings.Join(changes[0].Actions, ",") != "no-op" {
					t.Fatal("State가 재사용되지 않았습니다", changes)
				}
				state := filepath.Join(s.work, "states", template.Workspace, "terraform.tfstate")
				before, err := museumFileHash(state)
				if err != nil {
					t.Fatal(err)
				}
				plan := filepath.Join(s.work, "jobs", job.ID, "artifacts", "review.tfplan")
				if err := os.WriteFile(plan, []byte("변조된 시험 Plan"), 0600); err != nil {
					t.Fatal(err)
				}
				_, _, _, err = s.runNative(ctx, &job, "execute")
				if err == nil || !strings.Contains(err.Error(), "Plan 파일이 변경") {
					t.Fatal("변조 Plan이 차단되지 않았습니다", err)
				}
				after, err := museumFileHash(state)
				if err != nil || before != after {
					t.Fatal("차단한 실행에서 State가 변경됐습니다", err)
				}
			}
		})
	}
}
