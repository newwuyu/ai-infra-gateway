package provision

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"ai-infra-gateway/internal/db"
	"golang.org/x/crypto/ssh"
)

func TestSSHAuthMarkerAndNonDestructiveAuthorizedKeysScript(t *testing.T) {
	marker := sshAuthMarker("host-123")
	if marker != "ai-infra-gateway-managed:host-123" {
		t.Fatalf("unexpected marker: %q", marker)
	}

	scriptRoot := buildAuthorizedKeysScript("agw_exec", "")
	scriptSudo := buildAuthorizedKeysScript("agw_exec", "sudo -n ")

	for name, script := range map[string]string{"root": scriptRoot, "sudo": scriptSudo} {
		if strings.Contains(script, "cat > ") || strings.Contains(script, "cat >'") || strings.Contains(script, `cat > "$AK"`) {
			t.Fatalf("%s script must never overwrite authorized_keys directly:\n%s", name, script)
		}
		if !strings.Contains(script, `grep -vF -- "$MARKER" "$AK"`) {
			t.Fatalf("%s script must filter only the managed marker line:\n%s", name, script)
		}
		if !strings.Contains(script, `if [ "$RC" -ne 0 ] && [ "$RC" -ne 1 ]; then`) {
			t.Fatalf("%s script must abort on real grep errors (RC >= 2):\n%s", name, script)
		}
		if !strings.Contains(script, `mv -f "$NEW_AK" "$AK"`) {
			t.Fatalf("%s script must atomically replace authorized_keys:\n%s", name, script)
		}
	}
	if !strings.Contains(scriptSudo, `sudo -n grep -vF -- "$MARKER" "$AK"`) {
		t.Fatalf("sudo script must read authorized_keys with sudo -n:\n%s", scriptSudo)
	}
	if !strings.Contains(scriptSudo, `sudo -n install -m 0600`) {
		t.Fatalf("sudo script must install temp authorized_keys with sudo -n:\n%s", scriptSudo)
	}
}

func TestGenerateExecPrivateKeyAndRequirePersistedKey(t *testing.T) {
	pemStr, err := GenerateExecPrivateKeyPEM()
	if err != nil {
		t.Fatalf("GenerateExecPrivateKeyPEM: %v", err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(pemStr))
	if err != nil {
		t.Fatalf("ssh.ParsePrivateKey: %v", err)
	}
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		t.Fatalf("expected ed25519 key, got %q", signer.PublicKey().Type())
	}

	host := &db.SSHHost{
		ID:        "host-1",
		Host:      "127.0.0.1",
		Port:      1,
		AdminUser: "root",
		AuthType:  "password",
		HostKeyFP: "SHA256:TestPinned",
		ExecUser:  "agw_exec",
	}
	if _, err := ProvisionSSHHost(context.Background(), host, &db.SSHHostSecret{}, nil); err == nil {
		t.Fatal("expected error when ExecPrivateKey is empty")
	}
	if _, err := ProvisionSSHHost(context.Background(), host, &db.SSHHostSecret{ExecPrivateKey: "not-a-key"}, nil); err == nil {
		t.Fatal("expected error when ExecPrivateKey is invalid")
	}
}

func TestCheckAuthorizedKeyAndSwapRollbackScripts(t *testing.T) {
	checkRoot := buildCheckAuthorizedKeyScript("agw_exec", "")
	checkSudo := buildCheckAuthorizedKeyScript("agw_exec", "sudo -n ")

	for name, script := range map[string]string{"root": checkRoot, "sudo": checkSudo} {
		if !strings.Contains(script, `exit 10`) {
			t.Fatalf("%s check script must exit 10 when user missing:\n%s", name, script)
		}
		if !strings.Contains(script, `exit 11`) {
			t.Fatalf("%s check script must exit 11 when key/file missing:\n%s", name, script)
		}
		if !strings.Contains(script, `grep -qxF -- "$AUTH_LINE" "$AK"`) {
			t.Fatalf("%s check script must match exact authorized_keys line:\n%s", name, script)
		}
	}
	if strings.Contains(checkRoot, "sudo -n") {
		t.Fatalf("root check script must not use sudo:\n%s", checkRoot)
	}
	if !strings.Contains(checkSudo, "sudo -n true >/dev/null 2>&1 || exit 12") {
		t.Fatalf("sudo check script must distinguish sudo failure with exit 12:\n%s", checkSudo)
	}
	if !strings.Contains(checkSudo, `sudo -n grep -qxF -- "$AUTH_LINE" "$AK"`) {
		t.Fatalf("sudo check script must run grep with sudo -n:\n%s", checkSudo)
	}

	swap := buildSwapRunnerScript("sudo -n ", "/usr/local/bin/gw-runner.agw-new.1", "/usr/local/bin/gw-runner", "/usr/local/bin/gw-runner.agw-bak.1")
	cpIdx := strings.Index(swap, "sudo -n cp -p '/usr/local/bin/gw-runner' '/usr/local/bin/gw-runner.agw-bak.1'")
	mvIdx := strings.Index(swap, "sudo -n mv -f '/usr/local/bin/gw-runner.agw-new.1' '/usr/local/bin/gw-runner'")
	if cpIdx == -1 || mvIdx == -1 || cpIdx >= mvIdx {
		t.Fatalf("swap script must back up existing runner before atomic mv -f:\n%s", swap)
	}

	rb := buildRollbackRunnerScript("sudo -n ", "/usr/local/bin/gw-runner.agw-bak.1", "/usr/local/bin/gw-runner")
	if !strings.Contains(rb, "sudo -n test -f '/usr/local/bin/gw-runner.agw-bak.1'") ||
		!strings.Contains(rb, "sudo -n mv -f '/usr/local/bin/gw-runner.agw-bak.1' '/usr/local/bin/gw-runner'") ||
		!strings.Contains(rb, `echo "ROLLED_BACK"`) ||
		!strings.Contains(rb, `sudo -n rm -f '/usr/local/bin/gw-runner'`) ||
		!strings.Contains(rb, `echo "REMOVED_FRESH"`) {
		t.Fatalf("rollback script must restore backup or remove fresh install:\n%s", rb)
	}

	if CompareSemver("1.0.0", "1.1.0") >= 0 || CompareSemver("1.2.0", "1.1.0") <= 0 || CompareSemver("v1.1.0", "1.1.0") != 0 {
		t.Fatal("CompareSemver returned incorrect ordering")
	}

	// #38: ExecUser must not match AdminUser.
	pemStr, err := GenerateExecPrivateKeyPEM()
	if err != nil {
		t.Fatalf("GenerateExecPrivateKeyPEM: %v", err)
	}
	sameUserHost := &db.SSHHost{
		ID: "h-same", Host: "127.0.0.1", Port: 22, AdminUser: "ops", ExecUser: "ops",
		AuthType: "password", HostKeyFP: "SHA256:FP",
	}
	if _, err := ProvisionSSHHost(context.Background(), sameUserHost, &db.SSHHostSecret{AdminPassword: "pw", ExecPrivateKey: pemStr}, nil); err == nil {
		t.Fatal("expected ProvisionSSHHost to reject ExecUser == AdminUser")
	}

	// #37: IsOutdatedSemver must never treat invalid/unknown versions as outdated.
	if IsOutdatedSemver("", "1.1.1") || IsOutdatedSemver("dev", "1.1.1") || IsOutdatedSemver("unknown", "1.1.1") {
		t.Fatal("invalid semver must not be considered outdated")
	}
	if !IsOutdatedSemver("1.1.0", "1.1.1") || IsOutdatedSemver("1.1.1", "1.1.1") || IsOutdatedSemver("1.2.0", "1.1.1") {
		t.Fatal("IsOutdatedSemver returned incorrect result for valid versions")
	}

	// #38: Independent exec-user verification script checks UID/GID 0, root group, sudo/doas, and exits 23 when unverifiable.
	vRoot := buildVerifyExecUserScript("agw_exec", "")
	vSudo := buildVerifyExecUserScript("agw_exec", "sudo -n ")
	if !strings.Contains(vRoot, `EXEC_UID" -eq 0`) ||
		!strings.Contains(vRoot, `EXEC_GID" -eq 0`) ||
		!strings.Contains(vRoot, "id -G") ||
		!strings.Contains(vRoot, "sudo -n true") ||
		!strings.Contains(vRoot, "doas -n true") ||
		!strings.Contains(vRoot, "missing su/runuser") ||
		!strings.Contains(vRoot, "exit 23") ||
		!strings.Contains(vRoot, `PRIV_RC" -eq 21`) {
		t.Fatalf("root verify script missing strict exit-20/23 checks:\n%s", vRoot)
	}
	if !strings.Contains(vSudo, `sudo -n -u 'agw_exec'`) || !strings.Contains(vSudo, "doas -n true") || !strings.Contains(vSudo, "exit 23") {
		t.Fatalf("sudo verify script missing -u/doas/exit-23 check:\n%s", vSudo)
	}
	scriptRoot := buildAuthorizedKeysScript("agw_exec", "")
	if !strings.Contains(scriptRoot, `EXEC_GID" -eq 0`) || !strings.Contains(scriptRoot, "id -G") || !strings.Contains(scriptRoot, "doas -n true") {
		t.Fatalf("authorized_keys script missing GID 0 / root-group / doas checks:\n%s", scriptRoot)
	}
	if !strings.Contains(scriptRoot, vRoot) || !strings.Contains(scriptRoot, "cannot verify admin UID") || !strings.Contains(scriptRoot, "probe exit $PRIV_RC") {
		t.Fatal("authorized_keys verification lacks exit 23 diagnostics")
	}
	if err := execUserCheckError("agw_exec", "配置用户", context.DeadlineExceeded, ""); !strings.Contains(err.Error(), context.DeadlineExceeded.Error()) {
		t.Fatal("empty stderr lost the underlying error")
	}
	if err := execUserCheckError("agw_exec", "自检", context.DeadlineExceeded, "partial output"); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "partial output") {
		t.Fatal("partial stderr masked timeout")
	}
	if !strings.Contains(execUserSelfCheckScript, "exit 20") || !strings.Contains(execUserSelfCheckScript, "doas -n true") {
		t.Fatalf("shared execUserSelfCheckScript incomplete:\n%s", execUserSelfCheckScript)
	}
	if isExecUserSecurityExit(nil) || isExecUserUnverifiableExit(nil) || isExecUserSecurityExit(context.DeadlineExceeded) {
		t.Fatal("non-exit-20/23 errors must not be misclassified")
	}
}

func TestDialSSHStrictHandshakeTimeout(t *testing.T) {
	// #11: A stalling SSH peer must abort strictly within the context timeout.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		time.Sleep(2 * time.Second)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err = dialSSHStrict(ctx, ln.Addr().String(), "root", []ssh.AuthMethod{ssh.Password("pw")}, "SHA256:Test", 2*time.Second)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected handshake timeout error")
	}
	if elapsed > 600*time.Millisecond {
		t.Fatalf("expected handshake timeout promptly (<600ms), took %s", elapsed)
	}
}
