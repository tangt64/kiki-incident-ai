package codegen

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAutomationCodeSyntaxAndNonExecution(t *testing.T) {
	for _, tc := range []struct {
		engine, code string
		valid        bool
	}{
		{"ansible", "- hosts: test\n  tasks:\n    - ansible.builtin.debug:\n        msg: ready\n", true},
		{"ansible", "- hosts: test\n  hosts: other\n  tasks: []", false},
		{"ansible", "- hosts: test\n  tasks: [not-a-task]", false},
		{"ansible", "- hosts: test\n  tasks:\n    - name: missing action", false},
		{"ansible", "- tasks: []", false}, {"ansible", "- hosts: test\n  tasks: []", false}, {"ansible", "- hosts: test\n  roles: [base]\n---\n- hosts: other\n  roles: [other]", false},
		{"terraform", "resource \"terraform_data\" \"demo\" { input = \"hello\" }", true},
		{"terraform", "resource \"demo\" {", false}, {"terraform", "resource \"missing_name\" {}", false}, {"terraform", "not_tf \"x\" {}", false},
		{"shell", "#!/bin/sh\nset -eu\nprintf '%s\\n' hello\n", true},
		{"shell", "#!/bin/sh\nif true; then echo broken", false},
		{"shell", "#!/bin/sh\nvalues=(one two)\n", false},
		{"shell", "#!/usr/bin/env bash\nvalues=(one two)\nprintf '%s' \"${values[0]}\"", true},
		{"shell", "echo no-shebang", false}, {"shell", "#!/bin/sh\n# empty", false},
		{"shell", strings.Repeat("x", MaxCode+1), false}, {"unsupported", "hello", false},
	} {
		t.Run(tc.engine+fmt.Sprint(len(tc.code)), func(t *testing.T) {
			r := Validate(tc.engine, tc.code)
			if r.SyntaxValid != tc.valid {
				t.Fatalf("%+v", r)
			}
			if r.SHA256 != Digest(tc.code) {
				t.Fatal("hash mismatch")
			}
			if tc.valid && r.Status != "review_required" {
				t.Fatal("syntax promoted to execution permission")
			}
		})
	}
	marker := filepath.Join(t.TempDir(), "must-not-exist")
	r := Validate("shell", "#!/bin/sh\ntouch '"+marker+"'\n")
	if !r.SyntaxValid {
		t.Fatal(r)
	}
	if _, e := os.Stat(marker); !os.IsNotExist(e) {
		t.Fatal("validator executed draft")
	}
}
