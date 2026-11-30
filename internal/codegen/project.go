package codegen

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

const MaxProjectFiles = 24
const MaxProjectBytes = 128 << 10

type ProjectFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}
type FileReport struct {
	Path   string `json:"path"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	SHA256 string `json:"sha256"`
}
type Reference struct {
	From   string `json:"from"`
	Target string `json:"target"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

var projectPath = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./-]*$`)
var windowsReserved = regexp.MustCompile(`(?i)^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)`)

func ProjectDigest(files []ProjectFile) string {
	copy := append([]ProjectFile{}, files...)
	sort.Slice(copy, func(i, j int) bool { return copy[i].Path < copy[j].Path })
	b, _ := json.Marshal(copy)
	return Digest(string(b))
}

// Project entries are text data only, never extracted or opened by the server.
func CheckProjectFiles(files []ProjectFile) error { return CheckFiles(files, 2) }
func CheckFiles(files []ProjectFile, minimum int) error {
	if len(files) < minimum || len(files) > MaxProjectFiles {
		return fmt.Errorf("프로젝트는 %d~24개 파일이어야 합니다", minimum)
	}
	seen := map[string]bool{}
	spellings := map[string]string{}
	total := 0
	for _, f := range files {
		if len(f.Path) > 180 || !projectPath.MatchString(f.Path) || path.Clean(f.Path) != f.Path || strings.Contains(f.Path, "//") {
			return fmt.Errorf("안전하지 않은 파일 경로: %q", f.Path)
		}
		for _, part := range strings.Split(f.Path, "/") {
			if part == "." || part == ".." || strings.HasSuffix(part, ".") || windowsReserved.MatchString(part) {
				return fmt.Errorf("지원하지 않는 파일 경로: %q", f.Path)
			}
		}
		for p := f.Path; p != "."; p = path.Dir(p) {
			key := strings.ToLower(p)
			if original, ok := spellings[key]; ok && original != p {
				return fmt.Errorf("대소문자 경로 충돌: %s / %s", original, p)
			}
			spellings[key] = p
		}
		for _, ch := range f.Content {
			if ch < 32 && ch != '\n' && ch != '\r' && ch != '\t' || ch == 127 {
				return fmt.Errorf("텍스트가 아닌 제어 문자: %s", f.Path)
			}
		}
		lower := strings.ToLower(f.Path)
		if strings.HasPrefix(lower, "kiki-") || strings.Contains(lower, ".tfstate") || strings.HasSuffix(lower, ".pem") || strings.HasSuffix(lower, ".key") {
			return fmt.Errorf("예약되었거나 비밀 파일 경로: %q", f.Path)
		}
		if seen[lower] {
			return fmt.Errorf("중복 파일 경로: %s", f.Path)
		}
		seen[lower] = true
		if !utf8.ValidString(f.Content) || strings.ContainsRune(f.Content, 0) || len(f.Content) > MaxCode {
			return fmt.Errorf("파일 크기·텍스트 형식 오류: %s", f.Path)
		}
		total += len(f.Content)
	}
	if total > MaxProjectBytes {
		return fmt.Errorf("프로젝트 크기는 128 KiB 이하여야 합니다")
	}
	for f := range seen {
		for parent := path.Dir(f); parent != "."; parent = path.Dir(parent) {
			if seen[parent] {
				return fmt.Errorf("파일과 디렉터리 경로 충돌: %s", parent)
			}
		}
	}
	return nil
}
func ValidateProject(engine string, files []ProjectFile) Report {
	entry := "site.yml"
	if engine == "terraform" {
		entry = "main.tf"
	}
	return validateBundle(engine, files, entry, true)
}
func ValidateBundle(engine string, files []ProjectFile, entry string) Report {
	return validateBundle(engine, files, entry, false)
}
func validateBundle(engine string, files []ProjectFile, entry string, requireComponent bool) Report {
	r := Report{Status: "invalid", SHA256: ProjectDigest(files), Checks: []Check{}, Files: []FileReport{}, References: []Reference{}}
	if err := CheckFiles(files, 1); err != nil {
		r.Checks = append(r.Checks, Check{"프로젝트 파일", "failed", err.Error()})
		return r
	}
	if engine != "ansible" && engine != "terraform" {
		r.Checks = append(r.Checks, Check{"프로젝트 형식", "failed", "Ansible Role 또는 Terraform Module을 선택하세요"})
		return r
	}
	files = append([]ProjectFile{}, files...)
	index := map[string]string{}
	for _, f := range files {
		index[f.Path] = f.Content
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	r.SyntaxValid = true
	r.ReferencesValid = true
	if engine == "ansible" {
		validateAnsibleProject(index, &r, entry, requireComponent)
	} else {
		validateTerraformProject(index, &r, entry, requireComponent)
	}
	for _, f := range r.Files {
		if f.Status == "failed" {
			r.SyntaxValid = false
		}
	}
	for _, ref := range r.References {
		if ref.Status == "failed" {
			r.ReferencesValid = false
		}
	}
	for _, c := range r.Checks {
		if c.Status == "failed" {
			r.ReferencesValid = false
		}
	}
	if !r.SyntaxValid {
		r.ReferencesValid = false
		r.Checks = append(r.Checks, Check{"참조 검사 범위", "not_run", "구문 오류가 있는 파일의 참조는 완전히 검사할 수 없습니다"})
	}
	if r.SyntaxValid && r.ReferencesValid {
		r.Status = "review_required"
	}
	r.Checks = append(r.Checks, Check{"실환경 검증", "not_run", "Ansible·Terraform 명령, Jinja 렌더링, 외부 의존성 설치, Provider·inventory·State·대상 서버 검증은 수행하지 않았습니다"}, Check{"동적 참조", "not_run", "변수·조건·외부 Role/Module·동적 include는 정적으로 확정할 수 없는 경우 미검증으로 표시합니다"}, Check{"실행 권한", "not_run", "구문·참조 통과는 실행 승인이나 실제 성공을 뜻하지 않습니다"})
	return r
}
func addRef(r *Report, from, target, kind, status, detail string) {
	for _, x := range r.References {
		if x.From == from && x.Target == target && x.Kind == kind && x.Status == status {
			return
		}
	}
	r.References = append(r.References, Reference{from, target, kind, status, detail})
}
func hasFile(files map[string]string, p string) bool { _, ok := files[p]; return ok }
func dynamic(s string) bool {
	return strings.Contains(s, "{{") || strings.Contains(s, "{%") || strings.Contains(s, "${")
}
func localPath(base, target string) (string, bool) {
	if target == "" || strings.Contains(target, "\\") || strings.HasPrefix(target, "/") || strings.Contains(target, ":") {
		return "", false
	}
	p := path.Clean(path.Join(base, target))
	return p, p != ".." && !strings.HasPrefix(p, "../")
}
func checkCycles(graph map[string][]string, r *Report, kind string) {
	seen := map[string]int{}
	var visit func(string)
	visit = func(n string) {
		if seen[n] == 1 {
			addRef(r, n, n, kind, "failed", "순환 참조가 있습니다")
			return
		}
		if seen[n] == 2 {
			return
		}
		seen[n] = 1
		for _, next := range graph[n] {
			visit(next)
		}
		seen[n] = 2
	}
	keys := []string{}
	for k := range graph {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		visit(k)
	}
}
