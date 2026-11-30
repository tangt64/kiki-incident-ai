package codegen

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"gopkg.in/yaml.v3"
	"mvdan.cc/sh/v3/syntax"
)

const MaxCode = 32768

type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type Report struct {
	Status          string       `json:"status"`
	SyntaxValid     bool         `json:"syntax_valid"`
	SHA256          string       `json:"sha256"`
	Checks          []Check      `json:"checks"`
	Files           []FileReport `json:"files,omitempty"`
	References      []Reference  `json:"references,omitempty"`
	ReferencesValid bool         `json:"references_valid,omitempty"`
}

func ValidEngine(engine string) bool {
	return engine == "ansible" || engine == "terraform" || engine == "shell"
}
func Filename(engine string) string {
	switch engine {
	case "ansible":
		return "playbook.yml"
	case "terraform":
		return "main.tf"
	default:
		return "script.sh"
	}
}
func Digest(code string) string { h := sha256.Sum256([]byte(code)); return hex.EncodeToString(h[:]) }

// Parsing only: no shell, plugins, providers, lookups, or target connections run.
func Validate(engine, code string) Report {
	r := Report{Status: "invalid", SHA256: Digest(code), Checks: []Check{}}
	fail := func(detail string) Report {
		r.Checks = append(r.Checks, Check{"구문·구조 검사", "failed", detail})
		return r
	}
	if !ValidEngine(engine) {
		return fail("지원하지 않는 생성 형식입니다")
	}
	if strings.TrimSpace(code) == "" || len(code) > MaxCode || strings.ContainsRune(code, 0) {
		return fail("코드는 1~32768바이트의 텍스트여야 합니다")
	}
	switch engine {
	case "ansible":
		var plays []map[string]any
		d := yaml.NewDecoder(strings.NewReader(code))
		if err := d.Decode(&plays); err != nil {
			return fail(err.Error())
		}
		var more any
		if err := d.Decode(&more); err != io.EOF {
			return fail("Playbook은 하나의 YAML 문서여야 합니다")
		}
		if len(plays) == 0 {
			return fail("Playbook에 하나 이상의 play가 필요합니다")
		}
		for i, p := range plays {
			hosts, ok := p["hosts"].(string)
			if !ok || strings.TrimSpace(hosts) == "" {
				return fail(fmt.Sprintf("play %d: hosts 문자열이 필요합니다", i+1))
			}
			actions := false
			for _, key := range []string{"tasks", "pre_tasks", "post_tasks", "roles"} {
				if a, ok := p[key].([]any); ok && len(a) > 0 {
					actions = true
				}
			}
			for _, key := range []string{"tasks", "pre_tasks", "post_tasks", "handlers"} {
				if value, exists := p[key]; exists {
					if err := validateTasks(value); err != nil {
						return fail(fmt.Sprintf("play %d %s: %v", i+1, key, err))
					}
				}
			}
			if !actions {
				return fail(fmt.Sprintf("play %d: tasks 또는 roles가 필요합니다", i+1))
			}
		}
	case "terraform":
		f, diags := hclsyntax.ParseConfig([]byte(code), "main.tf", hcl.InitialPos)
		if diags.HasErrors() {
			return fail(diags.Error())
		}
		body := f.Body.(*hclsyntax.Body)
		if len(body.Blocks) == 0 {
			return fail("Terraform 최상위 블록이 필요합니다")
		}
		if len(body.Attributes) > 0 {
			return fail("Terraform 최상위에 직접 속성을 둘 수 없습니다")
		}
		labels := map[string]int{"terraform": 0, "provider": 1, "resource": 2, "data": 2, "variable": 1, "output": 1, "locals": 0, "module": 1, "check": 1, "moved": 0, "import": 0, "removed": 0}
		for _, b := range body.Blocks {
			n, ok := labels[b.Type]
			if !ok || len(b.Labels) != n {
				return fail("Terraform 블록 종류·라벨 수를 확인하세요: " + b.Type)
			}
		}
	case "shell":
		variant := syntax.LangBash
		first := strings.SplitN(code, "\n", 2)[0]
		if first == "#!/bin/sh" || first == "#!/usr/bin/env sh" {
			variant = syntax.LangPOSIX
		}
		if !strings.HasPrefix(first, "#!") || !(strings.Contains(first, "bash") || first == "#!/bin/sh" || first == "#!/usr/bin/env sh") {
			return fail("지원하는 sh 또는 bash shebang이 필요합니다")
		}
		f, err := syntax.NewParser(syntax.Variant(variant)).Parse(strings.NewReader(code), "script.sh")
		if err != nil {
			return fail(err.Error())
		}
		if len(f.Stmts) == 0 {
			return fail("실행문이 없는 스크립트입니다")
		}
	}
	r.SyntaxValid = true
	r.Status = "review_required"
	r.Checks = append(r.Checks, Check{"구문·구조 검사", "passed", "코드를 실행하지 않는 파서 검사 통과"})
	limitations := map[string]string{"ansible": "Ansible 모듈·inventory·변수 유효성, ansible-lint, --syntax-check 및 --check/--diff는 수행하지 않았습니다. lookup·플러그인도 실행하지 않았습니다.", "terraform": "terraform validate·plan, Provider 스키마·자격 증명·State·실제 자원은 확인하지 않았습니다. init·apply도 실행하지 않았습니다.", "shell": "ShellCheck·명령 존재·권한·OS 호환성·실행 결과는 확인하지 않았습니다."}
	r.Checks = append(r.Checks, Check{"실환경 검증", "not_run", limitations[engine]}, Check{"실행 권한", "not_run", "초안 생성 전용이며 실행·복구 승인을 부여하지 않습니다"})
	lower := strings.ToLower(code)
	for _, pattern := range []string{"local-exec", "remote-exec", "lookup(", "ansible.builtin.shell", "rm -", "mkfs", "shutdown", "reboot", "curl ", "wget ", "state: absent", "state:absent", "destroy"} {
		if strings.Contains(lower, pattern) {
			r.Checks = append(r.Checks, Check{"변경·외부 명령 검토", "warning", "검토 대상 표현: " + pattern})
		}
	}
	return r
}

func validateTasks(value any) error {
	tasks, ok := value.([]any)
	if !ok {
		return fmt.Errorf("task 목록이 필요합니다")
	}
	keywords := map[string]bool{}
	for _, k := range strings.Fields("name when register vars tags become become_user become_method become_flags delegate_to delegate_facts run_once loop loop_control with_items with_dict with_fileglob with_sequence with_nested with_list with_subelements with_together changed_when failed_when check_mode diff ignore_errors ignore_unreachable environment retries delay until notify no_log any_errors_fatal throttle timeout collections connection args listen async poll debugger rescue always block") {
		keywords[k] = true
	}
	for _, value := range tasks {
		task, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("task는 YAML 매핑이어야 합니다")
		}
		action := false
		for k, v := range task {
			if k == "block" || k == "rescue" || k == "always" {
				if err := validateTasks(v); err != nil {
					return err
				}
				if k == "block" {
					action = true
				}
				continue
			}
			if !keywords[k] && !strings.HasPrefix(k, "with_") {
				action = true
			}
		}
		if !action {
			return fmt.Errorf("task에 모듈 또는 block이 필요합니다")
		}
	}
	return nil
}
