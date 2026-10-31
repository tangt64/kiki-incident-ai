package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// Restrict the empty temporary file before writing any credentials. Chmod on
// Windows only changes the read-only attribute; it cannot enforce POSIX 0600.
func protectSSHCredentialFile(f *os.File) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("credential file identity: %w", err)
	}
	// A protected DACL disables inherited permissions. Only this process's
	// account may access the file, including when the parent grants broad access.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return fmt.Errorf("credential file security descriptor: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("credential file DACL: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(f.Name(), windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("protect credential file: %w", err)
	}
	return nil
}
