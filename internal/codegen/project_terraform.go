package codegen

import (
	"path"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

type tfProjectModule struct {
	variables map[string]bool
	outputs   map[string]bool
	locals    map[string]bool
	calls     map[string]*hclsyntax.Block
	resources map[string]bool
	bodies    map[string]*hclsyntax.Body
	targets   map[string]string
}

func tfConstant(expr hcl.Expression) (string, bool) {
	v, d := expr.Value(nil)
	if d.HasErrors() || !v.IsKnown() || v.IsNull() || v.Type() != cty.String {
		return "", false
	}
	return v.AsString(), true
}
func validateTerraformProject(files map[string]string, r *Report, entry string, requireModule bool) {
	mods := map[string]*tfProjectModule{}
	keys := []string{}
	for p := range files {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	for _, p := range keys {
		content := files[p]
		fr := FileReport{Path: p, SHA256: Digest(content), Status: "not_run", Detail: "문서·예제 파일: 실행하지 않았습니다"}
		if strings.HasSuffix(p, ".tf") {
			rr := Validate("terraform", content)
			fr.Status = "passed"
			fr.Detail = "HCL 구문·기본 구조 통과"
			// Terraform may have comment-only files within a valid multi-file module.
			f, diags := hclsyntax.ParseConfig([]byte(content), p, hcl.InitialPos)
			if diags.HasErrors() {
				fr.Status = "failed"
				fr.Detail = diags.Error()
			} else {
				body := f.Body.(*hclsyntax.Body)
				if !rr.SyntaxValid && len(body.Blocks) > 0 {
					fr.Status = "failed"
					fr.Detail = rr.Checks[0].Detail
				}
				if len(body.Attributes) > 0 {
					fr.Status = "failed"
					fr.Detail = "Terraform 최상위 직접 속성은 지원하지 않습니다"
				}
				dir := path.Dir(p)
				if mods[dir] == nil {
					mods[dir] = &tfProjectModule{map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]*hclsyntax.Block{}, map[string]bool{}, map[string]*hclsyntax.Body{}, map[string]string{}}
				}
				m := mods[dir]
				m.bodies[p] = body
				for _, b := range body.Blocks {
					if len(b.Labels) == 1 {
						n := b.Labels[0]
						duplicate := false
						switch b.Type {
						case "variable":
							_, duplicate = m.variables[n]
							_, hasDefault := b.Body.Attributes["default"]
							m.variables[n] = !hasDefault
						case "output":
							duplicate = m.outputs[n]
							m.outputs[n] = true
						case "module":
							duplicate = m.calls[n] != nil
							m.calls[n] = b
						}
						if duplicate {
							addRef(r, p, n, "중복 선언", "failed", "같은 Module 디렉터리에 이름이 중복됐습니다")
						}
					}
					if b.Type == "locals" {
						for n := range b.Body.Attributes {
							if m.locals[n] {
								addRef(r, p, n, "중복 local", "failed", "local 이름 중복")
							}
							m.locals[n] = true
						}
					}
					if (b.Type == "resource" || b.Type == "data") && len(b.Labels) == 2 {
						key := b.Type + "." + strings.Join(b.Labels, ".")
						if m.resources[key] {
							addRef(r, p, key, "중복 자원", "failed", "자원 선언 중복")
						}
						m.resources[key] = true
					}
				}
			}
		}
		r.Files = append(r.Files, fr)
	}
	if !hasFile(files, entry) {
		r.Checks = append(r.Checks, Check{"프로젝트 진입점", "failed", entry + "이 필요합니다"})
	}
	graph := map[string][]string{}
	localCalls := 0
	dirs := []string{}
	for d := range mods {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for _, dir := range dirs {
		m := mods[dir]
		callNames := []string{}
		for n := range m.calls {
			callNames = append(callNames, n)
		}
		sort.Strings(callNames)
		for _, n := range callNames {
			b := m.calls[n]
			from := b.TypeRange.Filename
			a := b.Body.Attributes["source"]
			if a == nil {
				addRef(r, from, n, "module source", "failed", "source가 없습니다")
				continue
			}
			src, constant := tfConstant(a.Expr)
			if !constant {
				addRef(r, from, n, "module source", "unverified", "source를 정적으로 확정할 수 없습니다")
				continue
			}
			if !strings.HasPrefix(src, "./") && !strings.HasPrefix(src, "../") {
				addRef(r, from, src, "외부 Module", "unverified", "외부 Module은 내려받거나 검사하지 않았습니다")
				continue
			}
			target, ok := localPath(dir, src)
			child := mods[target]
			if !ok || child == nil {
				addRef(r, from, src, "로컬 Module", "failed", "경계 밖 경로이거나 대상 .tf 파일이 없습니다")
				continue
			}
			m.targets[n] = target
			localCalls++
			graph[dir] = append(graph[dir], target)
			addRef(r, from, target, "로컬 Module", "passed", "Module 디렉터리 확인")
			for variable, required := range child.variables {
				if required && b.Body.Attributes[variable] == nil {
					addRef(r, from, n+"."+variable, "Module 입력", "failed", "기본값 없는 필수 입력이 누락됐습니다")
				}
			}
			for input := range b.Body.Attributes {
				switch input {
				case "source", "version", "count", "for_each", "providers", "depends_on":
					continue
				}
				if _, ok := child.variables[input]; !ok {
					addRef(r, from, n+"."+input, "Module 입력", "failed", "자식 Module에 선언되지 않은 입력입니다")
				} else {
					addRef(r, from, n+"."+input, "Module 입력", "passed", "자식 변수 선언 확인")
				}
			}
		}
	}
	if requireModule && localCalls == 0 {
		r.Checks = append(r.Checks, Check{"Module 구성", "failed", "프로젝트 내부 Module 호출이 하나 이상 필요합니다"})
	}
	for _, dir := range dirs {
		m := mods[dir]
		for _, p := range keys {
			body := m.bodies[p]
			if body == nil {
				continue
			}
			var walk func(*hclsyntax.Body)
			walk = func(b *hclsyntax.Body) {
				for _, a := range b.Attributes {
					for _, tr := range a.Expr.Variables() {
						names := []string{}
						for _, step := range tr {
							switch s := step.(type) {
							case hcl.TraverseRoot:
								names = append(names, s.Name)
							case hcl.TraverseAttr:
								names = append(names, s.Name)
							}
						}
						if len(names) < 2 {
							continue
						}
						status, detail := "passed", "같은 Module 디렉터리의 선언 확인"
						kind := names[0]
						target := strings.Join(names, ".")
						switch names[0] {
						case "var":
							if _, ok := m.variables[names[1]]; !ok {
								status = "failed"
								detail = "변수 선언이 없습니다"
							}
						case "local":
							if !m.locals[names[1]] {
								status = "failed"
								detail = "local 선언이 없습니다"
							}
						case "module":
							if m.calls[names[1]] == nil {
								status = "failed"
								detail = "Module 호출 선언이 없습니다"
							} else if childDir, ok := m.targets[names[1]]; ok && len(names) >= 3 {
								if !mods[childDir].outputs[names[2]] {
									status = "failed"
									detail = "자식 Module output 선언이 없습니다"
								}
							} else if _, ok := m.targets[names[1]]; !ok {
								status = "unverified"
								detail = "외부·동적 Module 출력은 검사하지 못했습니다"
							}
						case "data":
							if len(names) >= 3 && !m.resources["data."+names[1]+"."+names[2]] {
								status = "failed"
								detail = "data 선언이 없습니다"
							}
						case "each", "count", "path", "terraform", "self":
							continue
						default:
							if !m.resources["resource."+names[0]+"."+names[1]] {
								status = "failed"
								detail = "자원 선언이 없습니다"
							}
						}
						addRef(r, p, target, kind, status, detail)
					}
					// Inspect static file/templatefile references without invoking either function.
					hclsyntax.VisitAll(a.Expr, func(node hclsyntax.Node) hcl.Diagnostics {
						call, ok := node.(*hclsyntax.FunctionCallExpr)
						if !ok || (call.Name != "file" && call.Name != "templatefile") || len(call.Args) == 0 {
							return nil
						}
						ctx := &hcl.EvalContext{Variables: map[string]cty.Value{"path": cty.ObjectVal(map[string]cty.Value{"module": cty.StringVal(dir), "root": cty.StringVal(".")})}}
						v, diags := call.Args[0].Value(ctx)
						if diags.HasErrors() || !v.IsKnown() || v.IsNull() || v.Type() != cty.String {
							addRef(r, p, call.Name, call.Name, "unverified", "동적 파일 경로")
							return nil
						}
						target, ok := localPath(".", v.AsString())
						status, detail := "passed", "프로젝트 파일 확인"
						if !ok || !hasFile(files, target) {
							status = "failed"
							detail = "파일이 없거나 프로젝트 경계 밖입니다"
						}
						addRef(r, p, target, call.Name, status, detail)
						return nil
					})
				}
				for _, nested := range b.Blocks {
					walk(nested.Body)
				}
			}
			walk(body)
		}
	}
	checkCycles(graph, r, "Module 순환")
}
