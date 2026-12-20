// Operator file access on Windows, read from the actual access control lists.

package integration

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"golang.org/x/sys/windows"
)

// restrict replaces dir's DACL with an operator DACL: full control for the
// current user, SYSTEM and Administrators, and nothing inherited.
func restrict(t *testing.T, dir string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + user.User.Sid.String() + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// broadGrants lists each way path's DACL grants access to a broad Windows
// principal: Everyone, anonymous or interactive logons, authenticated
// users, or the built-in Users or Guests groups.
func broadGrants(t *testing.T, path string) []string {
	t.Helper()
	var broad []*windows.SID
	for _, kind := range []windows.WELL_KNOWN_SID_TYPE{
		windows.WinWorldSid,
		windows.WinAuthenticatedUserSid,
		windows.WinBuiltinUsersSid,
		windows.WinAnonymousSid,
		windows.WinBuiltinGuestsSid,
		windows.WinInteractiveSid,
	} {
		sid, err := windows.CreateWellKnownSid(kind)
		if err != nil {
			t.Fatal(err)
		}
		broad = append(broad, sid)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	// A descriptor with no DACL grants every principal full access.
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		return []string{"no DACL"}
	}
	if err != nil {
		t.Fatal(err)
	}
	if dacl == nil {
		return []string{"null DACL"}
	}
	var grants []string
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			grants = append(grants, fmt.Sprintf("ACE type %d", ace.Header.AceType))
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if slices.ContainsFunc(broad, sid.Equals) {
			grants = append(grants, sid.String())
		}
	}
	return grants
}

// widen adds an explicit Everyone read grant to path's DACL, so the test
// can prove broadGrants catches a broad grant before it relies on it.
func widen(t *testing.T, path string) {
	t.Helper()
	world, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	var pinner runtime.Pinner
	pinner.Pin(world)
	defer pinner.Unpin()
	entry := windows.EXPLICIT_ACCESS{
		AccessPermissions: windows.GENERIC_READ,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(world),
		},
	}
	dacl, err = windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{entry}, dacl)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// The test gives the deployment folder an operator DACL, then reads the
// actual DACL of every artifact, sidecars included, and fails on any grant to
// a broad principal. This is current-user evidence; it does not impersonate
// another account or claim cross-account isolation.
func TestNativeOperatorWindowsAccess(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	restrict(t, e.Dir)
	if _, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "install", "--admin", "root"); code != 0 {
		t.Fatalf("install exit %d", code)
	}
	backup := filepath.Join(e.Dir, "backup.db")
	if out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "backup", "--output", backup); code != 0 {
		t.Fatalf("backup exit %d: %s", code, out)
	}
	// An open store keeps the -wal and -shm sidecars present for inspection.
	st, err := store.OpenStore(t.Context(), e.Database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	paths := []string{e.Dir, e.Config, e.PublicKey, e.Database, e.Database + "-wal", e.Database + "-shm", e.AuditLog, backup, manifestOf(backup)}
	for _, path := range paths {
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
	}
	canary := filepath.Join(t.TempDir(), "canary.txt")
	if err := os.WriteFile(canary, []byte("canary"), 0o600); err != nil {
		t.Fatal(err)
	}
	widen(t, canary)
	world, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatal(err)
	}
	if grants := broadGrants(t, canary); !slices.Contains(grants, world.String()) {
		t.Fatalf("broadGrants on the widened canary: %v", grants)
	}
	err = filepath.WalkDir(e.Dir, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(e.Dir, path)
		if err != nil {
			return err
		}
		t.Logf("%s: %s", rel, sd.String())
		if grants := broadGrants(t, path); len(grants) > 0 {
			t.Errorf("%s: %s", rel, strings.Join(grants, ", "))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Log("current user created, read and wrote this deployment; other-user access is NOT TESTED; administrative access is not excluded")
	// The store's exclusive lock alone would make backup exit 1, so it is
	// released before the probe and the refusal must name the denied access.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	before := gatewaytest.FileSHA256(t, e.Database)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	cmd := exec.CommandContext(ctx, "pwsh.exe", "-NoProfile", "-Command", `$ErrorActionPreference = 'Stop'; $path = Join-Path $env:GATEWAY_ACL_DIR 'gateway.json'; $saved = Get-Acl -LiteralPath $path; $denied = Get-Acl -LiteralPath $path; $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User; $rule = [System.Security.AccessControl.FileSystemAccessRule]::new($sid, [System.Security.AccessControl.FileSystemRights]::Read, [System.Security.AccessControl.AccessControlType]::Deny); $denied.AddAccessRule($rule); try { Set-Acl -LiteralPath $path -AclObject $denied; & $env:GATEWAY_ACL_BINARY backup --config $path --output (Join-Path $env:GATEWAY_ACL_DIR 'denied.db'); if ($LASTEXITCODE -ne 1) { throw "expected permission refusal exit 1, got $LASTEXITCODE" }; 'access-denied native backup: exit 1' } finally { Set-Acl -LiteralPath $path -AclObject $saved }`)
	cmd.Env = append(os.Environ(), "GATEWAY_ACL_DIR="+e.Dir, "GATEWAY_ACL_BINARY="+gatewaytest.Binaries.Plain)
	output, err := cmd.CombinedOutput()
	cancel()
	if err != nil || !strings.Contains(string(output), "Access is denied") {
		t.Fatalf("test-owned access denial: %v: %s", err, output)
	}
	if gatewaytest.FileSHA256(t, e.Database) != before {
		t.Fatal("permission refusal changed live authority")
	}
	t.Logf("current-user access-denial probe (original DACL restored): %s", output)
}
