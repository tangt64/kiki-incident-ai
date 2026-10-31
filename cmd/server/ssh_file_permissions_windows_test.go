package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func assertPrivateSSHFile(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	want, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	// Compare the actual protected DACL after atomic replacement, not the
	// meaningless Windows FileMode permission bits.
	// Windows may retain the automatic-inheritance bookkeeping bit even on a
	// protected DACL. It grants no access; keep every ACE and protection bit.
	if err := sd.SetControl(windows.SE_DACL_AUTO_INHERITED, 0); err != nil {
		t.Fatal(err)
	}
	if sd.String() != want.String() {
		t.Fatalf("credential DACL: got %s, want %s", sd.String(), want.String())
	}
}

func TestSSHCredentialsExcludeInheritedWindowsAccess(t *testing.T) {
	dir := t.TempDir()
	parent, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := parent.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ssh.json")
	// Start with an existing file inheriting Everyone access, then replace it.
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := openSSHCredentials(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := store.save("node", sshCredential{User: "lab", Password: "test-only"}); err != nil {
			t.Fatal(err)
		}
		if err := store.saveProfile("lab", sshCredential{User: "lab", Password: "profile-test-only"}); err != nil {
			t.Fatal(err)
		}
		assertPrivateSSHFile(t, path)
		assertPrivateSSHFile(t, store.profilePath)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("temporary credentials leaked: %v, %v", entries, err)
	}
}
