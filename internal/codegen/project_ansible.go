package codegen

import (
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

func readYAML(code string) (any, error) {
	d := yaml.NewDecoder(strings.NewReader(code))
	var v any
	if err := d.Decode(&v); err != nil {
		if err == io.EOF {
			return nil, nil
		}
		return nil, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, fmt.Errorf("YAML 문서는 하나만 허용합니다")
	}
	return v, nil
}
func roleOf(file string) string {
	p := strings.Split(file, "/")
	if len(p) > 2 && p[0] == "roles" {
		return p[1]
	}
	return ""
}
func validateAnsibleProject(files map[string]string, r *Report, entry string, requireRole bool) {
	roles := map[string]bool{}
	handlers := map[string]bool{}
	parsed := map[string]any{}
	fileGraph := map[string][]string{}
	roleGraph := map[string][]string{}
	keys := []string{}
	for p := range files {
		keys = append(keys, p)
		if role := roleOf(p); role != "" {
			for _, kind := range []string{"tasks", "handlers", "defaults", "vars", "meta"} {
				if p == "roles/"+role+"/"+kind+"/main.yml" || p == "roles/"+role+"/"+kind+"/main.yaml" {
					roles[role] = true
				}
			}
		}
	}
	if !hasFile(files, entry) {
		r.Checks = append(r.Checks, Check{"프로젝트 진입점", "failed", entry + "이 필요합니다"})
	}
	if requireRole && len(roles) == 0 {
		r.Checks = append(r.Checks, Check{"Role 구성", "failed", "roles/<이름>/ 아래 main.yml 또는 main.yaml 파일이 필요합니다"})
	}
	// Sort before diagnostics so persisted reports and UI are deterministic.
	sort.Strings(keys)
	for _, p := range keys {
		content := files[p]
		fr := FileReport{Path: p, SHA256: Digest(content), Status: "not_run", Detail: "문서·설정·Jinja 파일: 실행 또는 렌더링하지 않았습니다"}
		if strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml") {
			v, err := readYAML(content)
			parsed[p] = v
			if err == nil {
				switch {
				case p == entry:
					rr := Validate("ansible", content)
					if !rr.SyntaxValid {
						err = fmt.Errorf("%s", rr.Checks[0].Detail)
					}
				case roleOf(p) != "" && (strings.Contains(p, "/tasks/") || strings.Contains(p, "/handlers/")):
					err = validateTasks(v)
				case roleOf(p) != "" && (strings.Contains(p, "/defaults/") || strings.Contains(p, "/vars/") || strings.Contains(p, "/meta/")):
					if v != nil {
						if _, ok := v.(map[string]any); !ok {
							err = fmt.Errorf("변수·메타 파일은 매핑이어야 합니다")
						}
					}
				}
			}
			fr.Status = "passed"
			fr.Detail = "YAML 구문·파일 종류별 기본 구조 통과"
			if err != nil {
				fr.Status = "failed"
				fr.Detail = err.Error()
				delete(parsed, p)
			}
		}
		r.Files = append(r.Files, fr)
		if v, ok := parsed[p].([]any); ok && strings.Contains(p, "/handlers/") {
			for _, x := range v {
				if task, ok := x.(map[string]any); ok {
					if n, ok := task["name"].(string); ok {
						handlers[n] = true
						handlers[roleOf(p)+" : "+n] = true
					}
					switch listen := task["listen"].(type) {
					case string:
						handlers[listen] = true
					case []any:
						for _, v := range listen {
							if s, ok := v.(string); ok {
								handlers[s] = true
							}
						}
					}
				}
			}
		}
	}
	roleRef := func(from, name string) {
		if name == "" || dynamic(name) {
			addRef(r, from, name, "role", "unverified", "동적 Role 이름은 확정할 수 없습니다")
			return
		}
		status, detail := "passed", "프로젝트 내부 Role 확인"
		if !roles[name] {
			status = "failed"
			detail = "참조한 로컬 Role이 없습니다. 외부 Role은 자동 설치하지 않습니다"
		}
		addRef(r, from, "roles/"+name, "role", status, detail)
		if current := roleOf(from); current != "" && roles[name] {
			roleGraph[current] = append(roleGraph[current], name)
		}
	}
	fileRef := func(from, target, kind string) {
		if dynamic(target) || target == "" {
			addRef(r, from, target, kind, "unverified", "변수로 결정되는 파일은 확인하지 못했습니다")
			return
		}
		bases := []string{path.Dir(from)}
		if role := roleOf(from); role != "" {
			if kind == "template" {
				bases = []string{"roles/" + role + "/templates"}
			}
			if kind == "copy" {
				bases = []string{"roles/" + role + "/files"}
			}
		} else if kind == "template" || kind == "copy" {
			folder := "files"
			if kind == "template" {
				folder = "templates"
			}
			bases = append(bases, folder)
		}
		normalized := ""
		for _, base := range bases {
			p, ok := localPath(base, target)
			if !ok {
				continue
			}
			normalized = p
			if hasFile(files, p) {
				addRef(r, from, p, kind, "passed", "프로젝트 파일 확인")
				if kind == "include_tasks" || kind == "import_tasks" {
					fileGraph[from] = append(fileGraph[from], p)
				}
				return
			}
		}
		addRef(r, from, target, kind, "failed", "파일이 없거나 프로젝트 경계를 벗어납니다: "+normalized)
	}
	var walk func(string, any)
	walk = func(from string, value any) {
		switch v := value.(type) {
		case []any:
			for _, x := range v {
				walk(from, x)
			}
		case map[string]any:
			if all, ok := v["roles"].([]any); ok {
				for _, item := range all {
					switch a := item.(type) {
					case string:
						roleRef(from, a)
					case map[string]any:
						name, _ := a["role"].(string)
						roleRef(from, name)
					}
				}
			}
			if deps, ok := v["dependencies"].([]any); ok && strings.Contains(from, "/meta/") {
				for _, item := range deps {
					switch a := item.(type) {
					case string:
						roleRef(from, a)
					case map[string]any:
						name, _ := a["role"].(string)
						roleRef(from, name)
					}
				}
			}
			if refs, ok := v["vars_files"].([]any); ok {
				for _, ref := range refs {
					if s, ok := ref.(string); ok {
						fileRef(from, s, "vars_files")
					} else {
						addRef(r, from, "vars_files", "vars_files", "unverified", "조건부 파일 목록은 확인하지 못했습니다")
					}
				}
			}
			for key, item := range v {
				short := strings.TrimPrefix(key, "ansible.builtin.")
				switch short {
				case "include_role", "import_role":
					if a, ok := item.(map[string]any); ok {
						name, _ := a["name"].(string)
						roleRef(from, name)
					} else {
						addRef(r, from, short, "role", "unverified", "Role 인자를 확인할 수 없습니다")
					}
				case "include_tasks", "import_tasks":
					target, _ := item.(string)
					if a, ok := item.(map[string]any); ok {
						target, _ = a["file"].(string)
					}
					fileRef(from, target, short)
				case "template", "copy":
					if a, ok := item.(map[string]any); ok {
						if remote, ok := a["remote_src"].(bool); ok && remote {
							addRef(r, from, "remote_src", short, "unverified", "원격 파일은 검사하지 않았습니다")
						} else if target, ok := a["src"].(string); ok {
							fileRef(from, target, short)
						}
					} else {
						addRef(r, from, short, short, "unverified", "축약 인자는 정적으로 확인하지 못했습니다")
					}
				case "notify":
					names := []string{}
					switch a := item.(type) {
					case string:
						names = append(names, a)
					case []any:
						for _, x := range a {
							if s, ok := x.(string); ok {
								names = append(names, s)
							}
						}
					}
					for _, name := range names {
						status, detail := "passed", "프로젝트의 handler 이름·listen 선언 확인 (실행 범위 미검증)"
						if dynamic(name) {
							status = "unverified"
							detail = "동적 handler 이름"
						} else if !handlers[name] {
							status = "failed"
							detail = "handler 선언이 없습니다"
						}
						addRef(r, from, name, "handler", status, detail)
					}
				}
				// Recurse through task blocks and plays, not arbitrary module arguments.
				if key == "tasks" || key == "pre_tasks" || key == "post_tasks" || key == "handlers" || key == "block" || key == "rescue" || key == "always" {
					walk(from, item)
				}
			}
		}
	}
	for _, p := range keys {
		if v, ok := parsed[p]; ok && (p == entry || strings.Contains(p, "/tasks/") || strings.Contains(p, "/handlers/") || strings.Contains(p, "/meta/")) {
			walk(p, v)
		}
	}
	checkCycles(fileGraph, r, "task 순환")
	checkCycles(roleGraph, r, "Role 의존성 순환")
}
