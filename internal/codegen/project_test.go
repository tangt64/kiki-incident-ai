package codegen

import (
	"strings"
	"testing"
)

func ansibleProjectFixture() []ProjectFile {
	return []ProjectFile{
		{"site.yml", "- hosts: test_nodes\n  vars_files: [vars/shared.yml]\n  roles: [web]\n"},
		{"vars/shared.yml", "environment: local\n"},
		{"roles/web/tasks/main.yml", "- ansible.builtin.include_tasks: configure.yml\n"},
		{"roles/web/tasks/configure.yml", "- name: Configure\n  ansible.builtin.template:\n    src: web.conf.j2\n    dest: /tmp/example.conf\n  notify: restart web\n"},
		{"roles/web/handlers/main.yml", "- name: restart web\n  ansible.builtin.debug:\n    msg: draft\n"},
		{"roles/web/defaults/main.yml", "web_port: 8080\n"},
		{"roles/web/meta/main.yml", "dependencies: [common]\n"},
		{"roles/web/templates/web.conf.j2", "port={{ web_port }}\n"},
		{"roles/common/defaults/main.yml", "common_value: true\n"},
	}
}
func tfProjectFixture() []ProjectFile {
	return []ProjectFile{
		{"main.tf", "module \"web\" {\n source = \"./modules/web\"\n name = var.environment\n}\n"},
		{"variables.tf", "variable \"environment\" { type = string }\n"},
		{"outputs.tf", "output \"id\" { value = module.web.id }\n"},
		{"modules/web/main.tf", "resource \"terraform_data\" \"node\" { input = var.name }\nlocals { config = file(\"${path.module}/config.txt\") }\n"},
		{"modules/web/variables.tf", "variable \"name\" { type = string }\n"},
		{"modules/web/outputs.tf", "output \"id\" { value = terraform_data.node.id }\n"},
		{"modules/web/config.txt", "draft\n"},
	}
}
func editProject(files []ProjectFile, p, value string) []ProjectFile {
	out := []ProjectFile{}
	for _, f := range files {
		if f.Path == p {
			if value != "" {
				f.Content = value
				out = append(out, f)
			}
		} else {
			out = append(out, f)
		}
	}
	return out
}
func TestAutomationProjectReferenceValidation(t *testing.T) {
	for _, engine := range []string{"ansible", "terraform"} {
		files := ansibleProjectFixture()
		if engine == "terraform" {
			files = tfProjectFixture()
		}
		r := ValidateProject(engine, files)
		if !r.SyntaxValid || !r.ReferencesValid || r.Status != "review_required" {
			t.Fatalf("%s: %+v", engine, r)
		}
		if len(r.Files) != len(files) || len(r.References) == 0 {
			t.Fatal("missing detailed report")
		}
		reverse := append([]ProjectFile{}, files...)
		for i, j := 0, len(reverse)-1; i < j; i, j = i+1, j-1 {
			reverse[i], reverse[j] = reverse[j], reverse[i]
		}
		if ProjectDigest(files) != ProjectDigest(reverse) {
			t.Fatal("hash depends on ordering")
		}
	}
	for _, tc := range []struct{ name, engine, path, content string }{
		{"missing role", "ansible", "roles/common/defaults/main.yml", ""},
		{"missing template", "ansible", "roles/web/templates/web.conf.j2", ""},
		{"missing include", "ansible", "roles/web/tasks/configure.yml", ""},
		{"missing handler", "ansible", "roles/web/handlers/main.yml", "- name: other\n  ansible.builtin.debug: {msg: hi}\n"},
		{"task cycle", "ansible", "roles/web/tasks/configure.yml", "- ansible.builtin.include_tasks: main.yml\n"},
		{"role cycle", "ansible", "roles/common/defaults/main.yml", "value: local\n"},
		{"yaml syntax", "ansible", "roles/web/defaults/main.yml", "bad: [\n"},
		{"missing child", "terraform", "main.tf", "module \"web\" { source = \"./modules/missing\" }\n"},
		{"missing required input", "terraform", "main.tf", "module \"web\" { source = \"./modules/web\" }\n"},
		{"extra input", "terraform", "main.tf", "module \"web\" {\n source = \"./modules/web\"\n name = var.environment\n extra = true\n}\n"},
		{"missing output", "terraform", "outputs.tf", "output \"id\" { value = module.web.missing }\n"},
		{"missing variable", "terraform", "variables.tf", "variable \"other\" {}\n"},
		{"missing file", "terraform", "modules/web/config.txt", ""},
		{"unsafe file", "terraform", "modules/web/main.tf", "locals { secret = file(\"/etc/passwd\") }\n"},
		{"module cycle", "terraform", "modules/web/main.tf", "module \"back\" { source = \"../..\" }\n"},
		{"hcl syntax", "terraform", "outputs.tf", "output \"x\" { value = }\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := ansibleProjectFixture()
			if tc.engine == "terraform" {
				files = tfProjectFixture()
			}
			files = editProject(files, tc.path, tc.content)
			if tc.name == "role cycle" {
				files = append(files, ProjectFile{"roles/common/meta/main.yml", "dependencies: [web]\n"})
			}
			r := ValidateProject(tc.engine, files)
			if r.Status != "invalid" {
				t.Fatalf("invalid reference accepted: %+v", r)
			}
		})
	}
	dynamicFiles := editProject(ansibleProjectFixture(), "site.yml", "- hosts: test_nodes\n  roles: [\"{{ selected_role }}\"]\n")
	r := ValidateProject("ansible", dynamicFiles)
	found := false
	for _, ref := range r.References {
		if ref.Status == "unverified" {
			found = true
		}
	}
	if !found || r.Status != "review_required" {
		t.Fatal("dynamic reference presented as proven")
	}
}
func TestAutomationProjectArchivePathAndLimits(t *testing.T) {
	for _, p := range []string{"../escape.tf", "/root.tf", "C:/path.tf", "roles\\web\\main.yml", "a//b.tf", "a/../b.tf", ".git/config", "CON.txt", "kiki-manifest.json", "Terraform.tfstate", "dir./x.tf"} {
		files := []ProjectFile{{"main.tf", "# draft"}, {p, "text"}}
		if CheckProjectFiles(files) == nil {
			t.Fatalf("unsafe path accepted: %s", p)
		}
	}
	for _, files := range [][]ProjectFile{
		{{"main.tf", "x"}, {"MAIN.tf", "y"}}, {{"modules", "x"}, {"modules/web/main.tf", "y"}}, {{"main.tf", strings.Repeat("x", MaxCode+1)}, {"other.tf", "y"}},
	} {
		if CheckProjectFiles(files) == nil {
			t.Fatal("invalid project accepted")
		}
	}
	if CheckProjectFiles([]ProjectFile{{"main.tf", "one"}}) == nil {
		t.Fatal("singleton project accepted")
	}
}
