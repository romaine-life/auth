package client

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestInstalledHostTrustReportsNoDifferences(t *testing.T) {
	root := t.TempDir()
	config, err := SSHConfig("Subsystem sftp sftp-server.exe\n", root)
	if err != nil {
		t.Fatal(err)
	}
	want := &hostTrust{root: root, user: "nelson", original: config, config: config, ca: []byte("ssh-ed25519 AAAA ca\n"), principals: []byte("device:owner/nelsonpc@nelsonpc/nelson\n")}
	if err := os.MkdirAll(filepath.Join(root, "romaine-principals"), 0755); err != nil {
		t.Fatal(err)
	}
	put := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(root, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	put("romaine-ca.pub", want.ca)
	put(filepath.Join("romaine-principals", "nelson"), want.principals)
	if d := want.differences(); len(d) != 0 {
		t.Fatalf("installed trust matching the wanted trust reported %v", d)
	}
	put("romaine-ca.pub", []byte("ssh-ed25519 BBBB rotated\n"))
	put(filepath.Join("romaine-principals", "nelson"), []byte("device:owner/old@nelsonpc/nelson\n"))
	stale := *want
	stale.original = "Subsystem sftp sftp-server.exe\n"
	if d := stale.differences(); !slices.Equal(d, []string{"SSH CA key", "principals for nelson", "sshd_config trust block"}) {
		t.Fatalf("drifted trust reported %v", d)
	}
	if err := os.Remove(filepath.Join(root, "romaine-ca.pub")); err != nil {
		t.Fatal(err)
	}
	if d := want.differences(); !slices.Contains(d, "SSH CA key") {
		t.Fatalf("missing CA key reported %v", d)
	}
}

func TestRemovingTheLastLoginRemovesAllMachineTrust(t *testing.T) {
	root := t.TempDir()
	original := "Subsystem sftp sftp-server.exe\n"
	config, err := SSHConfig(original, root)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "romaine-principals")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	put := func(path, data string) {
		if err := os.WriteFile(path, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	put(filepath.Join(root, "sshd_config"), config)
	put(filepath.Join(root, "romaine-ca.pub"), "ssh-ed25519 AAAA ca\n")
	put(filepath.Join(dir, "nelson"), "device:owner/mac@nelsonpc/nelson\n")
	put(filepath.Join(dir, "other"), "device:owner/mac@nelsonpc/other\n")
	var applied []string
	apply := func(path, before, after string) error {
		applied = append(applied, after)
		put(path, after)
		return nil
	}

	if err := removeHostTrust(root, "other", apply); err != nil {
		t.Fatal(err)
	}
	if logins, _ := installedLogins(root); !slices.Equal(logins, []string{"nelson"}) || len(applied) != 0 {
		t.Fatalf("removing one of two logins left %v and applied %d configs", logins, len(applied))
	}
	if _, err := os.Stat(filepath.Join(root, "romaine-ca.pub")); err != nil {
		t.Fatalf("CA key removed while a login still trusts it: %v", err)
	}

	if err := removeHostTrust(root, "nelson", apply); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(applied, []string{original}) {
		t.Fatalf("last removal applied %q, want the config without the trust block", applied)
	}
	for _, gone := range []string{filepath.Join(root, "romaine-ca.pub"), dir} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("%s left after removing the last login: %v", gone, err)
		}
	}
	if logins, err := installedLogins(root); err != nil || len(logins) != 0 {
		t.Fatalf("installed logins after removal: %v, %v", logins, err)
	}
	if err := removeHostTrust(root, "nelson", apply); err != nil || len(applied) != 1 {
		t.Fatalf("removing trust that is already gone: %v, %d applies", err, len(applied))
	}
}

// A release job's certificate (AHT-231) may only run at-update: its principal is installed
// with the forced command and restrict, never bare.
func TestReleasePrincipalIsInstalledOnlyWithItsCommandAndRestrict(t *testing.T) {
	const user, host = "nelson", "NELSONPC"
	const machine = "device:owner/upstairspc@nelsonpc/nelson"
	const line = `command="\"C:\Program Files\at-home\at-update\current\at-update.exe\" --task-run",restrict forgejo-release:at-update`
	if got := ReleasePrincipalLine(); got != line {
		t.Fatalf("release line is %q, want %q", got, line)
	}
	options, principal := principalLineParts(line)
	if principal != "forgejo-release:at-update" || !slices.Equal(options, []string{`command="\"C:\Program Files\at-home\at-update\current\at-update.exe\" --task-run"`, "restrict"}) {
		t.Fatalf("release line read as %q %q", options, principal)
	}
	reordered := `restrict,command="\"C:\Program Files\at-home\at-update\current\at-update.exe\" --task-run" forgejo-release:at-update`
	for _, accepted := range [][]string{{machine}, {machine, line}, {line, machine}, {machine, reordered}} {
		if err := validateHostPrincipals(user, accepted, host); err != nil {
			t.Fatalf("refused %q: %v", accepted, err)
		}
	}
	refused := map[string]string{
		"bare":                    "forgejo-release:at-update",
		"restrict alone":          "restrict forgejo-release:at-update",
		"command alone":           `command="\"C:\Program Files\at-home\at-update\current\at-update.exe\" --task-run" forgejo-release:at-update`,
		"another command":         `command="cmd.exe",restrict forgejo-release:at-update`,
		"a longer command":        `command="\"C:\Program Files\at-home\at-update\current\at-update.exe\" --task-run & cmd.exe",restrict forgejo-release:at-update`,
		"an unquoted command":     `command=cmd.exe,restrict forgejo-release:at-update`,
		"a pty added back":        `command="\"C:\Program Files\at-home\at-update\current\at-update.exe\" --task-run",restrict,pty forgejo-release:at-update`,
		"forwarding added back":   `command="\"C:\Program Files\at-home\at-update\current\at-update.exe\" --task-run",restrict,port-forwarding forgejo-release:at-update`,
		"the NAS wake principal":  `command="\"C:\Program Files\at-home\at-update\current\at-update.exe\" --task-run",restrict forgejo-release:nas-wake`,
		"an unknown principal":    `command="\"C:\Program Files\at-home\at-update\current\at-update.exe\" --task-run",restrict forgejo-release:shell`,
		"a second principal":      line + " root",
		"a principal in the tail": line + ",root",
		"an unclosed quote":       `command="\"C:\Program Files\at-home\at-update\current\at-update.exe\" --task-run,restrict forgejo-release:at-update`,
	}
	for name, bad := range refused {
		if validateHostPrincipals(user, []string{machine, bad}, host) == nil {
			t.Fatalf("accepted %s: %q", name, bad)
		}
	}
	if validateHostPrincipals(user, []string{machine, line, reordered}, host) == nil {
		t.Fatal("accepted the release principal twice")
	}
	if validateHostPrincipals(user, []string{line}, host) == nil {
		t.Fatal("accepted a login with no machine principal")
	}
	// Machine principals are checked as before, with or without the release line.
	for _, bad := range []string{"device:owner/upstairspc@otherpc/nelson", "device:owner/upstairspc@nelsonpc/root", "root"} {
		if validateHostPrincipals(user, []string{bad, line}, host) == nil || validateSSHPrincipals(user, []string{bad}, host) == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	// An account's own authorized_keys (--user-scope) never takes the release principal.
	if validateSSHPrincipals(user, []string{machine, line}, host) == nil {
		t.Fatal("account trust accepted the release line")
	}
}

func TestPrincipalsFileKeepsTheReleaseLineWhole(t *testing.T) {
	const a, b = "device:owner/upstairspc@nelsonpc/nelson", "device:owner/treadmill@nelsonpc/nelson"
	file := a + " " + b + "\r\n\r\n  " + ReleasePrincipalLine() + "\r\n"
	if got := PrincipalLines(file); !slices.Equal(got, []string{a, b, ReleasePrincipalLine()}) {
		t.Fatalf("principals file read as %q", got)
	}
	if got := PrincipalLines(a + "\n" + b + "\n"); !slices.Equal(got, []string{a, b}) {
		t.Fatalf("machine principals read as %q", got)
	}
	if err := validateHostPrincipals("nelson", PrincipalLines(file), "nelsonpc"); err != nil {
		t.Fatal(err)
	}
}

// The agents' domain account (SES-314) is a login as Win32-OpenSSH names it, romaine\claude,
// and its principals end in it exactly; a local login's are checked as before.
func TestADomainLoginTakesOnlyItsOwnPrincipals(t *testing.T) {
	const user, host = `romaine\claude`, "UPSTAIRSPC"
	const agent = `device:owner/agent-nelsonpc@upstairspc/romaine\claude`
	if err := validateHostPrincipals(user, []string{agent}, host); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`device:owner/agent-nelsonpc@upstairspc/claude`,
		`device:owner/agent-nelsonpc@upstairspc/romaine\other`,
		`device:owner/agent-nelsonpc@nelsonpc/romaine\claude`,
		`device:owner/agent-nelsonpc@upstairspc/x\romaine\claude`,
		`device:owner/agent-nelsonpc@upstairspc/romaine\claude` + "\nroot",
	} {
		if validateSSHPrincipals(user, []string{bad}, host) == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	for _, login := range []string{`romaine\`, `\claude`, `a\b\c`, `romaine/claude`, `romaine\cla ude`, `averyveryverylongdomain\claude`} {
		if validLogin(login) {
			t.Fatalf("%q is a login", login)
		}
	}
	if validateSSHPrincipals("upstairspc", []string{agent}, host) == nil {
		t.Fatal("a local login took the domain account's principal")
	}
	if err := validateSSHPrincipals("upstairspc", []string{"device:owner/nelsonpc@upstairspc/upstairspc"}, host); err != nil {
		t.Fatal(err)
	}
}

// sshd on Windows expands %u to romaine\claude, so the principals it reads are claude in a
// romaine folder; the folder is listed as the login and goes with its last account's file.
func TestADomainLoginsPrincipalsLiveWhereSshdReadsThem(t *testing.T) {
	root := t.TempDir()
	if got, want := principalsPathOn("windows", root, `ROMAINE\claude`), filepath.Join(root, "romaine-principals", "romaine", "claude"); got != want {
		t.Fatalf("Windows principals at %s, want %s", got, want)
	}
	if got, want := principalsPathOn("linux", root, "nelson"), filepath.Join(root, "romaine-principals", "nelson"); got != want {
		t.Fatalf("a local login's principals at %s, want %s", got, want)
	}
	original := "Subsystem sftp sftp-server.exe\n"
	config, err := SSHConfig(original, root)
	if err != nil {
		t.Fatal(err)
	}
	put := func(path, data string) {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	const user = `romaine\claude`
	agent := `device:owner/agent-nelsonpc@upstairspc/romaine\claude` + "\n"
	put(filepath.Join(root, "sshd_config"), config)
	put(filepath.Join(root, "romaine-ca.pub"), "ssh-ed25519 AAAA ca\n")
	put(principalsPath(root, "upstairspc"), "device:owner/nelsonpc@upstairspc/upstairspc\n")
	want := &hostTrust{root: root, user: hostLogin(user), original: config, config: config, ca: []byte("ssh-ed25519 AAAA ca\n"), principals: []byte(agent)}
	if d := want.differences(); !slices.Equal(d, []string{"principals for " + hostLogin(user)}) {
		t.Fatalf("missing domain principals reported %v", d)
	}
	put(principalsPath(root, user), agent)
	if d := want.differences(); len(d) != 0 {
		t.Fatalf("installed domain principals reported %v", d)
	}
	if logins, err := installedLogins(root); err != nil || !slices.Equal(logins, []string{user, "upstairspc"}) {
		t.Fatalf("installed logins %v, %v", logins, err)
	}
	var applied []string
	apply := func(path, before, after string) error {
		applied = append(applied, after)
		put(path, after)
		return nil
	}
	if err := removeHostTrust(root, user, apply); err != nil {
		t.Fatal(err)
	}
	if logins, _ := installedLogins(root); !slices.Equal(logins, []string{"upstairspc"}) || len(applied) != 0 {
		t.Fatalf("removing the domain login left %v and applied %d configs", logins, len(applied))
	}
	if _, err := os.Stat(filepath.Dir(principalsPath(root, user))); runtime.GOOS == "windows" && !os.IsNotExist(err) {
		t.Fatalf("the domain's folder outlived its last account: %v", err)
	}
	if err := removeHostTrust(root, "upstairspc", apply); err != nil || !slices.Equal(applied, []string{original}) {
		t.Fatalf("removing the last login: %v, applied %q", err, applied)
	}
}
func TestSSHConfigIsGlobalIdempotentAndPreservesExistingSettings(t *testing.T) {
	original := "PasswordAuthentication no\nMatch Group administrators\n  AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys\n"
	config, e := SSHConfig(original, "C:/ProgramData/ssh")
	if e != nil {
		t.Fatal(e)
	}
	if !strings.HasSuffix(config, original) || strings.Index(config, "TrustedUserCAKeys") > strings.Index(config, "Match Group") {
		t.Fatal("CA settings are inside a Match block or settings were lost")
	}
	again, e := SSHConfig(config, "C:/ProgramData/ssh")
	if e != nil || again != config {
		t.Fatal("host setup is not idempotent")
	}
	if _, e = SSHConfig("TrustedUserCAKeys /existing\n", "/etc/ssh"); e == nil {
		t.Fatal("overwrote another CA configuration")
	}
}

// glimmung's retired hand-placed trust, as nelsonlaptop's sshd_config has it, is removed
// and the managed block installed; another CA, or one at another path, still stops it (ATR-2).
func TestSSHConfigRemovesGlimmungsRetiredTrust(t *testing.T) {
	keep := "Match Group administrators\r\n       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys\r\n"
	original := keep + "# auth.romaine.life is the sole SSH CA issuer (glimmung remote-host execution)\r\n" +
		`TrustedUserCAKeys C:\ProgramData\ssh\auth-ca.pub` + "\r\n" +
		`AuthorizedPrincipalsFile C:\ProgramData\ssh\auth_principals\%u` + "\r\n"
	config, err := SSHConfig(original, `C:\ProgramData\ssh`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(config, "auth-ca.pub") || strings.Contains(config, "auth_principals") || strings.Contains(config, "glimmung") {
		t.Fatal(config)
	}
	if !strings.HasSuffix(config, strings.ReplaceAll(keep, "\r\n", "\n")) || !strings.HasPrefix(config, trustStart) {
		t.Fatal(config)
	}
	for _, other := range []string{`TrustedUserCAKeys C:\elsewhere\auth-ca.pub`, `AuthorizedPrincipalsFile C:\ProgramData\ssh\auth_principals\other`} {
		if _, err := SSHConfig(other, `C:\ProgramData\ssh`); err == nil {
			t.Fatalf("removed %q", other)
		}
	}
}
