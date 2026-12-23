package provision

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/landlock"

	"golang.org/x/crypto/ssh"
)

var (
	errFingerprintProbe    = errors.New("fingerprint_probe_only")
	errFingerprintMismatch = errors.New("fingerprint_mismatch")
	// ErrLandlockGateFailed marks errors where the target host itself failed the Landlock ABI v3+ gate.
	ErrLandlockGateFailed = errors.New("landlock_gate_failed")
	// ErrExecUserSecurityFailed marks errors where the execution account failed UID/GID/sudo/doas checks.
	ErrExecUserSecurityFailed = errors.New("exec_user_security_failed")
	reSafeLinuxUser           = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

type SSHProbeResult struct {
	Connected    bool   `json:"connected"`
	Fingerprint  string `json:"fingerprint"`
	MatchedSaved bool   `json:"matched_saved"`
	LatencyMs    int64  `json:"latency_ms"`
	Message      string `json:"message"`
}

type SSHProvisionResult struct {
	Arch          string `json:"arch"`
	LandlockABI   int    `json:"landlock_abi"`
	RunnerVersion string `json:"runner_version"`
	ExecUser      string `json:"exec_user"`
	RunnerPath    string `json:"runner_path"`
	LatencyMs     int64  `json:"latency_ms"`
	Message       string `json:"message"`
}

// GenerateExecPrivateKeyPEM generates a fresh Ed25519 private key in OpenSSH PEM format
// for the gateway's unprivileged SSH execution user. Callers MUST durably persist this key
// before invoking ProvisionSSHHost so remote authorized_keys can never outrun the DB.
func GenerateExecPrivateKeyPEM() (string, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("生成执行账号 SSH 密钥失败: %w", err)
	}
	privBlock, err := ssh.MarshalPrivateKey(priv, "ai-infra-gateway-exec")
	if err != nil {
		return "", fmt.Errorf("序列化私钥失败: %w", err)
	}
	return string(pem.EncodeToMemory(privBlock)), nil
}

var reStrictSemver = regexp.MustCompile(`^[vV]?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$`)

// ParseSemver strictly parses a semantic version string (optional leading 'v').
// Returns ok=false for empty or unparseable version strings (e.g. "dev", "unknown").
func ParseSemver(s string) ([3]int, bool) {
	var out [3]int
	m := reStrictSemver.FindStringSubmatch(strings.TrimSpace(s))
	if len(m) != 4 {
		return out, false
	}
	for i := 0; i < 3; i++ {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// CompareSemver compares two dot-separated version strings (optional leading 'v').
// Returns -1 if a < b, 0 if equal, 1 if a > b.
func CompareSemver(a, b string) int {
	pa, okA := ParseSemver(a)
	pb, okB := ParseSemver(b)
	if !okA || !okB {
		return strings.Compare(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	for i := 0; i < 3; i++ {
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	return 0
}

// IsOutdatedSemver returns true strictly when both versions parse as valid semver
// and current < expected. Invalid/unknown versions are never treated as outdated.
func IsOutdatedSemver(current, expected string) bool {
	pa, okA := ParseSemver(current)
	pb, okB := ParseSemver(expected)
	if !okA || !okB {
		return false
	}
	for i := 0; i < 3; i++ {
		if pa[i] < pb[i] {
			return true
		}
		if pa[i] > pb[i] {
			return false
		}
	}
	return false
}

func sshAuthMarker(hostID string) string {
	return "ai-infra-gateway-managed:" + strings.TrimSpace(hostID)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

const (
	exitExecUserSecurity     = 20
	exitExecUserUnverifiable = 23

	// execUserSelfCheckScript verifies the connected execution account has non-zero UID/GID,
	// does not belong to root group (GID 0), and cannot invoke non-interactive sudo/doas.
	execUserSelfCheckScript = `if [ "$(id -u)" -eq 0 ]; then echo "exec user must not have UID 0" >&2; exit 20; fi
if [ "$(id -g)" -eq 0 ]; then echo "exec user must not have primary GID 0" >&2; exit 20; fi
for g in $(id -G); do if [ "$g" -eq 0 ]; then echo "exec user must not belong to root group (GID 0)" >&2; exit 20; fi; done
if command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then echo "exec user must not have passwordless sudo" >&2; exit 20; fi
if command -v doas >/dev/null 2>&1 && doas -n true >/dev/null 2>&1; then echo "exec user must not have passwordless doas" >&2; exit 20; fi`
)

func isExecUserSecurityExit(err error) bool {
	var exitErr *ssh.ExitError
	return errors.As(err, &exitErr) && exitErr.ExitStatus() == exitExecUserSecurity
}

func isExecUserUnverifiableExit(err error) bool {
	var exitErr *ssh.ExitError
	return errors.As(err, &exitErr) && exitErr.ExitStatus() == exitExecUserUnverifiable
}

// buildAuthorizedKeysScript returns a POSIX sh script executed via `sh -s -- <marker> <key_file>`.
// It preserves all pre-existing entries in authorized_keys, replacing only lines matching the
// gateway-managed marker comment ($1) with the contents of the uploaded temp key file ($2).
func buildAuthorizedKeysScript(execUser, sudo string) string {
	u := shellQuote(execUser)
	return fmt.Sprintf(`set -e
MARKER="$1"
KEY_FILE="$2"
if ! id %s >/dev/null 2>&1; then
  %suseradd -m -s /bin/sh %s
fi
EXEC_UID=$(id -u %s)
if [ "$EXEC_UID" -eq 0 ]; then
  echo "exec user must not have UID 0" >&2
  exit 20
fi
EXEC_GID=$(id -g %s)
if [ "$EXEC_GID" -eq 0 ]; then
  echo "exec user must not have primary GID 0" >&2
  exit 20
fi
for g in $(id -G %s); do
  if [ "$g" -eq 0 ]; then
    echo "exec user must not belong to root group (GID 0)" >&2
    exit 20
  fi
done
if [ "$(id -u)" -eq 0 ]; then
  PRIV_RC=0
  if command -v su >/dev/null 2>&1; then
    su -s /bin/sh %s -c 'if command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then exit 21; fi; if command -v doas >/dev/null 2>&1 && doas -n true >/dev/null 2>&1; then exit 22; fi' || PRIV_RC=$?
  elif command -v runuser >/dev/null 2>&1; then
    runuser -u %s -- sh -c 'if command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then exit 21; fi; if command -v doas >/dev/null 2>&1 && doas -n true >/dev/null 2>&1; then exit 22; fi' || PRIV_RC=$?
  fi
  if [ "$PRIV_RC" -eq 21 ] || [ "$PRIV_RC" -eq 22 ]; then
    echo "exec user must not have passwordless sudo/doas" >&2
    exit 20
  fi
fi
HOME_DIR=$(getent passwd %s | cut -d: -f6)
EXEC_GROUP=$(id -gn %s)
SSH_DIR="$HOME_DIR/.ssh"
AK="$SSH_DIR/authorized_keys"
NEW_AK="$SSH_DIR/.authorized_keys.agw.$$"
TMP_AK=$(mktemp)
trap 'rm -f "$TMP_AK" "$KEY_FILE"; %srm -f "$NEW_AK"' EXIT
%smkdir -p "$SSH_DIR"
%schmod 700 "$SSH_DIR"
%stouch "$AK"
set +e
%sgrep -vF -- "$MARKER" "$AK" > "$TMP_AK"
RC=$?
set -e
if [ "$RC" -ne 0 ] && [ "$RC" -ne 1 ]; then
  exit "$RC"
fi
cat "$KEY_FILE" >> "$TMP_AK"
%sinstall -m 0600 -o %s -g "$EXEC_GROUP" "$TMP_AK" "$NEW_AK"
%smv -f "$NEW_AK" "$AK"
%schown %s:"$EXEC_GROUP" "$SSH_DIR"
`, u, sudo, u, u, u, u, u, u, u, u, sudo, sudo, sudo, sudo, sudo, sudo, u, sudo, sudo, u)
}

// buildCheckAuthorizedKeyScript deterministically checks whether execUser exists and its
// authorized_keys already contains the exact key line ($1):
//   exit 0  -> exact key line already present (skip rewriting authorized_keys)
//   exit 10 -> execUser does not exist (must create user and install key)
//   exit 11 -> authorized_keys missing or does not contain the exact key line
//   exit 12 -> passwordless sudo check failed (abort without rewriting)
//   other   -> unexpected error (abort without rewriting)
func buildCheckAuthorizedKeyScript(execUser, sudo string) string {
	u := shellQuote(execUser)
	sudoCheck := ""
	if sudo != "" {
		sudoCheck = fmt.Sprintf("%strue >/dev/null 2>&1 || exit 12\n", sudo)
	}
	return fmt.Sprintf(`set -e
AUTH_LINE="$1"
if ! id %s >/dev/null 2>&1; then
  exit 10
fi
HOME_DIR=$(getent passwd %s | cut -d: -f6)
if [ -z "$HOME_DIR" ]; then
  exit 10
fi
%sAK="$HOME_DIR/.ssh/authorized_keys"
if ! %stest -f "$AK"; then
  exit 11
fi
set +e
%sgrep -qxF -- "$AUTH_LINE" "$AK"
RC=$?
set -e
if [ "$RC" -eq 0 ]; then
  exit 0
fi
if [ "$RC" -eq 1 ]; then
  exit 11
fi
exit "$RC"
`, u, u, sudoCheck, sudo, sudo)
}

// buildVerifyExecUserScript independently verifies that execUser is non-UID-0, non-root-group,
// and has no passwordless sudo/doas privilege, regardless of whether authorized_keys needed rewriting.
// Exit codes: 20 = confirmed security violation, 23 = unverifiable environment (missing su/runuser or probe error).
func buildVerifyExecUserScript(execUser, sudo string) string {
	u := shellQuote(execUser)
	privCheck := `'if command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then exit 21; fi; if command -v doas >/dev/null 2>&1 && doas -n true >/dev/null 2>&1; then exit 22; fi'`
	sudoProbe := fmt.Sprintf(`if [ "$(id -u)" -eq 0 ]; then
  PRIV_RC=0
  if command -v su >/dev/null 2>&1; then
    su -s /bin/sh %s -c %s || PRIV_RC=$?
  elif command -v runuser >/dev/null 2>&1; then
    runuser -u %s -- sh -c %s || PRIV_RC=$?
  else
    echo "cannot verify exec user sudo/doas privilege (missing su/runuser)" >&2
    exit 23
  fi
  if [ "$PRIV_RC" -eq 21 ] || [ "$PRIV_RC" -eq 22 ]; then
    echo "exec user must not have passwordless sudo/doas" >&2
    exit 20
  fi
  if [ "$PRIV_RC" -ne 0 ]; then
    echo "cannot verify exec user sudo/doas privilege (probe exit $PRIV_RC)" >&2
    exit 23
  fi
fi`, u, privCheck, u, privCheck)
	if sudo != "" {
		sudoProbe = fmt.Sprintf(`PRIV_RC=0
%s-u %s sh -c %s || PRIV_RC=$?
if [ "$PRIV_RC" -eq 21 ] || [ "$PRIV_RC" -eq 22 ]; then
  echo "exec user must not have passwordless sudo/doas" >&2
  exit 20
fi
if [ "$PRIV_RC" -ne 0 ]; then
  echo "cannot verify exec user sudo/doas privilege (probe exit $PRIV_RC)" >&2
  exit 23
fi`, sudo, u, privCheck)
	}
	return fmt.Sprintf(`set -e
EXEC_UID=$(id -u %s)
if [ "$EXEC_UID" -eq 0 ]; then
  echo "exec user must not have UID 0" >&2
  exit 20
fi
EXEC_GID=$(id -g %s)
if [ "$EXEC_GID" -eq 0 ]; then
  echo "exec user must not have primary GID 0" >&2
  exit 20
fi
for g in $(id -G %s); do
  if [ "$g" -eq 0 ]; then
    echo "exec user must not belong to root group (GID 0)" >&2
    exit 20
  fi
done
%s
`, u, u, u, sudoProbe)
}

// buildRemoveManagedKeyScript removes only the gateway-managed marker line ($1)
// from execUser's authorized_keys while preserving every other authorized key.
func buildRemoveManagedKeyScript(execUser, sudo string) string {
	u := shellQuote(execUser)
	return fmt.Sprintf(`set -e
MARKER="$1"
if ! id %s >/dev/null 2>&1; then
  exit 0
fi
HOME_DIR=$(getent passwd %s | cut -d: -f6)
if [ -z "$HOME_DIR" ]; then
  exit 0
fi
AK="$HOME_DIR/.ssh/authorized_keys"
if ! %stest -f "$AK"; then
  exit 0
fi
EXEC_GROUP=$(id -gn %s)
NEW_AK="$HOME_DIR/.ssh/.authorized_keys.agw.$$"
TMP_AK=$(mktemp)
trap 'rm -f "$TMP_AK"; %srm -f "$NEW_AK"' EXIT
set +e
%sgrep -vF -- "$MARKER" "$AK" > "$TMP_AK"
RC=$?
set -e
if [ "$RC" -ne 0 ] && [ "$RC" -ne 1 ]; then
  exit "$RC"
fi
%sinstall -m 0600 -o %s -g "$EXEC_GROUP" "$TMP_AK" "$NEW_AK"
%smv -f "$NEW_AK" "$AK"
`, u, u, sudo, u, sudo, sudo, sudo, u, sudo)
}

// buildSwapRunnerScript backs up an existing runner binary (preserving mode/owner) and
// atomically moves the pre-verified staged binary into place.
func buildSwapRunnerScript(sudo, stagePath, runnerPath, backupPath string) string {
	st := shellQuote(stagePath)
	rp := shellQuote(runnerPath)
	bp := shellQuote(backupPath)
	return fmt.Sprintf(`set -e
if %stest -f %s; then
  %scp -p %s %s
fi
%smv -f %s %s
`, sudo, rp, sudo, rp, bp, sudo, st, rp)
}

// buildRollbackRunnerScript restores the backed-up previous runner binary atomically,
// or removes the freshly installed binary when no backup exists (first-time install).
func buildRollbackRunnerScript(sudo, backupPath, runnerPath string) string {
	bp := shellQuote(backupPath)
	rp := shellQuote(runnerPath)
	return fmt.Sprintf(`set -e
if %stest -f %s; then
  %smv -f %s %s
  echo "ROLLED_BACK"
else
  %srm -f %s
  echo "REMOVED_FRESH"
fi
`, sudo, bp, sudo, bp, rp, sudo, rp)
}

func buildAdminAuthMethods(authType string, sec *db.SSHHostSecret) ([]ssh.AuthMethod, error) {
	switch authType {
	case "private_key":
		if strings.TrimSpace(sec.AdminPrivateKey) == "" {
			return nil, errors.New("未配置 SSH 管理私钥")
		}
		var signer ssh.Signer
		var err error
		if sec.AdminPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(sec.AdminPrivateKey), []byte(sec.AdminPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(sec.AdminPrivateKey))
		}
		if err != nil {
			return nil, fmt.Errorf("解析 SSH 管理私钥失败: %v", err)
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	default:
		if sec.AdminPassword == "" {
			return nil, errors.New("未配置 SSH 管理密码")
		}
		return []ssh.AuthMethod{ssh.Password(sec.AdminPassword)}, nil
	}
}

func dialSSHStrict(ctx context.Context, addr, user string, auth []ssh.AuthMethod, pinnedFP string, timeout time.Duration) (*ssh.Client, string, error) {
	var observedFP string
	cfg := &ssh.ClientConfig{
		User:    user,
		Auth:    auth,
		Timeout: timeout,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			observedFP = ssh.FingerprintSHA256(key)
			if pinnedFP == "" {
				return errFingerprintProbe
			}
			if observedFP != pinnedFP {
				return errFingerprintMismatch
			}
			return nil
		},
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(dctx, "tcp", addr)
	if err != nil {
		return nil, observedFP, err
	}
	if deadline, ok := dctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(dctx, func() { _ = rawConn.Close() })
	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
	stopCancel()
	if err != nil {
		_ = rawConn.Close()
		if dctx.Err() != nil && !errors.Is(err, errFingerprintProbe) && !errors.Is(err, errFingerprintMismatch) {
			return nil, observedFP, dctx.Err()
		}
		return nil, observedFP, err
	}
	_ = rawConn.SetDeadline(time.Time{})
	return ssh.NewClient(sshConn, chans, reqs), observedFP, nil
}

// ProbeSSHHost probes host fingerprint without sending credentials when savedFP is empty,
// or verifies the pinned fingerprint before authenticating when savedFP is set.
func ProbeSSHHost(ctx context.Context, host *db.SSHHost, sec *db.SSHHostSecret) (*SSHProbeResult, error) {
	port := host.Port
	if port <= 0 {
		port = 22
	}
	pinnedFP := strings.TrimSpace(host.HostKeyFP)
	var auth []ssh.AuthMethod
	if pinnedFP != "" {
		var err error
		auth, err = buildAdminAuthMethods(host.AuthType, sec)
		if err != nil {
			return nil, err
		}
	}

	start := time.Now()
	addr := fmt.Sprintf("%s:%d", host.Host, port)
	client, fp, err := dialSSHStrict(ctx, addr, host.AdminUser, auth, pinnedFP, 10*time.Second)
	lat := time.Since(start).Milliseconds()
	if err != nil {
		if errors.Is(err, errFingerprintProbe) {
			return &SSHProbeResult{
				Connected:    false,
				Fingerprint:  fp,
				MatchedSaved: false,
				LatencyMs:    lat,
				Message:      "已探测到主机指纹（未发送任何凭据），请核对后点击「信任并自动纳管」",
			}, nil
		}
		if errors.Is(err, errFingerprintMismatch) {
			return &SSHProbeResult{
				Connected:    false,
				Fingerprint:  fp,
				MatchedSaved: false,
				LatencyMs:    lat,
				Message:      "警告：主机指纹与已保存记录不一致，已在认证前中止连接",
			}, nil
		}
		return &SSHProbeResult{
			Connected:   false,
			Fingerprint: fp,
			LatencyMs:   lat,
			Message:     fmt.Sprintf("连接/认证失败: %s", crypto.RedactSecrets(err.Error(), sec.AdminPassword, sec.AdminPassphrase)),
		}, nil
	}
	_ = client.Close()
	return &SSHProbeResult{
		Connected:    true,
		Fingerprint:  fp,
		MatchedSaved: true,
		LatencyMs:    lat,
		Message:      "SSH 指纹校验与管理账号认证成功",
	}, nil
}

func runSimpleSSH(ctx context.Context, client *ssh.Client, cmd string, stdin []byte) (string, string, error) {
	var (
		mu   sync.Mutex
		sess *ssh.Session
	)
	stopCancel := context.AfterFunc(ctx, func() {
		mu.Lock()
		s := sess
		mu.Unlock()
		if s != nil {
			_ = s.Close()
		}
	})
	defer stopCancel()

	type sshRes struct {
		stdout string
		stderr string
		err    error
	}
	done := make(chan sshRes, 1)
	go func() {
		s, err := client.NewSession()
		if err != nil {
			done <- sshRes{err: err}
			return
		}
		mu.Lock()
		sess = s
		mu.Unlock()
		defer s.Close()
		if ctx.Err() != nil {
			done <- sshRes{err: ctx.Err()}
			return
		}
		var stdout, stderr bytes.Buffer
		s.Stdout = &stdout
		s.Stderr = &stderr
		if stdin != nil {
			s.Stdin = bytes.NewReader(stdin)
		}
		err = s.Run(cmd)
		done <- sshRes{stdout: stdout.String(), stderr: stderr.String(), err: err}
	}()

	select {
	case r := <-done:
		return r.stdout, r.stderr, r.err
	case <-ctx.Done():
		mu.Lock()
		s := sess
		mu.Unlock()
		if s != nil {
			_ = s.Close()
		}
		// Ensure the worker goroutine releases buffers before returning when session closes.
		select {
		case r := <-done:
			return r.stdout, r.stderr, ctx.Err()
		case <-time.After(2 * time.Second):
			return "", "", ctx.Err()
		}
	}
}

// ProvisionSSHHost verifies the target is Linux with Landlock ABI v3+ support, atomically installs
// gw-runner, reuses sec.ExecPrivateKey without touching authorized_keys when it already works
// (only installing its public key if the exec user cannot authenticate yet), and verifies execution.
// ProvisionSSHHost never generates or rotates SSH keys.
func ProvisionSSHHost(ctx context.Context, host *db.SSHHost, sec *db.SSHHostSecret, runnerFetcher func(arch string) ([]byte, error)) (*SSHProvisionResult, error) {
	pinnedFP := strings.TrimSpace(host.HostKeyFP)
	if pinnedFP == "" {
		return nil, errors.New("请先探测并绑定主机 HostKey 指纹后再执行纳管初始化")
	}
	if sec == nil || strings.TrimSpace(sec.ExecPrivateKey) == "" {
		return nil, errors.New("缺少已持久化的低权限执行账号私钥，已中止远端变更")
	}
	execSigner, err := ssh.ParsePrivateKey([]byte(sec.ExecPrivateKey))
	if err != nil {
		return nil, fmt.Errorf("解析低权限执行账号私钥失败，已中止远端变更: %v", err)
	}
	execUser := strings.TrimSpace(host.ExecUser)
	if execUser == "" {
		execUser = "agw_exec"
	}
	if execUser == "root" || !reSafeLinuxUser.MatchString(execUser) {
		return nil, fmt.Errorf("非法的执行用户名 %q（不能为 root，仅允许小写字母/数字/下划线/短横线）", execUser)
	}
	if strings.EqualFold(execUser, strings.TrimSpace(host.AdminUser)) {
		return nil, fmt.Errorf("低权限执行用户名 %q 不能与管理账号相同，请指定独立的低权限账号（如 agw_exec）", execUser)
	}
	runnerPath := strings.TrimSpace(host.RunnerPath)
	if runnerPath == "" {
		runnerPath = "/usr/local/bin/gw-runner"
	}
	if !strings.HasPrefix(runnerPath, "/") || strings.ContainsAny(runnerPath, " \t\r\n'\"$`;&|") {
		return nil, fmt.Errorf("非法的 gw-runner 路径: %q", runnerPath)
	}

	auth, err := buildAdminAuthMethods(host.AuthType, sec)
	if err != nil {
		return nil, err
	}

	pctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	start := time.Now()
	addr := fmt.Sprintf("%s:%d", host.Host, host.Port)
	client, _, err := dialSSHStrict(pctx, addr, host.AdminUser, auth, pinnedFP, 15*time.Second)
	if err != nil {
		if errors.Is(err, errFingerprintMismatch) {
			return nil, errors.New("主机指纹不匹配，已中止纳管操作")
		}
		return nil, fmt.Errorf("SSH 管理连接失败: %s", crypto.RedactSecrets(err.Error(), sec.AdminPassword, sec.AdminPassphrase))
	}
	defer client.Close()

	// 1. Check OS & CPU architecture.
	unameOut, unameErr, err := runSimpleSSH(pctx, client, "uname -s && uname -m", nil)
	if err != nil {
		return nil, fmt.Errorf("检测目标系统信息失败: %s %s", err.Error(), strings.TrimSpace(unameErr))
	}
	lines := strings.Split(strings.TrimSpace(unameOut), "\n")
	if len(lines) < 2 {
		return nil, fmt.Errorf("无法识别系统信息: %q", unameOut)
	}
	osName := strings.TrimSpace(lines[0])
	rawArch := strings.TrimSpace(lines[1])
	if !strings.EqualFold(osName, "Linux") {
		return nil, fmt.Errorf("%w: 目标主机操作系统为 %q，本项目仅支持启用 Landlock ABI v%d+ 的 Linux 6.2+ 主机", ErrLandlockGateFailed, osName, landlock.MinLandlockABI)
	}
	var arch string
	switch rawArch {
	case "x86_64", "amd64":
		arch = "amd64"
	case "aarch64", "arm64":
		arch = "arm64"
	default:
		return nil, fmt.Errorf("暂不支持目标 CPU 架构 %q（仅支持 amd64 / arm64）", rawArch)
	}

	// 2. Upload gw-runner binary to a staging file in the target directory (do NOT replace yet).
	runnerBin, err := runnerFetcher(arch)
	if err != nil {
		return nil, err
	}
	sudo := ""
	if host.AdminUser != "root" {
		sudo = "sudo -n "
	}
	nonce := time.Now().UnixNano()
	tmpPath := fmt.Sprintf("/tmp/.gw-runner.%d", nonce)
	stagePath := fmt.Sprintf("%s.agw-new.%d", runnerPath, nonce)
	backupPath := fmt.Sprintf("%s.agw-bak.%d", runnerPath, nonce)
	if _, stderr, err := runSimpleSSH(pctx, client, fmt.Sprintf("umask 077 && cat > %s", shellQuote(tmpPath)), runnerBin); err != nil {
		return nil, fmt.Errorf("上传 gw-runner 失败: %s", strings.TrimSpace(stderr))
	}
	stageCmd := fmt.Sprintf("%sinstall -m 0755 %s %s && rm -f %s",
		sudo, shellQuote(tmpPath), shellQuote(stagePath), shellQuote(tmpPath))
	if _, stderr, err := runSimpleSSH(pctx, client, stageCmd, nil); err != nil {
		_, _, _ = runSimpleSSH(pctx, client, fmt.Sprintf("rm -f %s; %srm -f %s", shellQuote(tmpPath), sudo, shellQuote(stagePath)), nil)
		return nil, fmt.Errorf("暂存 gw-runner 到 %s 失败（若非 root 账号请确认配置了免密 sudo）: %s", stagePath, strings.TrimSpace(stderr))
	}
	cleanupStage := func() {
		cctx, cc := context.WithTimeout(context.Background(), 5*time.Second)
		defer cc()
		_, _, _ = runSimpleSSH(cctx, client, fmt.Sprintf("%srm -f %s", sudo, shellQuote(stagePath)), nil)
	}

	// 3. Pre-swap verification: validate the staged binary's Landlock ABI v3+ BEFORE replacing runnerPath.
	//    Only wrap with ErrLandlockGateFailed when the runner explicitly reports unsupported/low ABI.
	checkOut, checkErr, err := runSimpleSSH(pctx, client, fmt.Sprintf("%s --check", shellQuote(stagePath)), nil)
	var checkRes landlock.CheckResult
	parseErr := json.Unmarshal([]byte(strings.TrimSpace(checkOut)), &checkRes)
	var exitErr *ssh.ExitError
	isGateExit := errors.As(err, &exitErr) && exitErr.ExitStatus() == landlock.ExitLandlockUnsupported
	if err != nil || parseErr != nil || !checkRes.Supported || checkRes.ABIVersion < landlock.MinLandlockABI {
		cleanupStage()
		if parseErr == nil && (!checkRes.Supported || checkRes.ABIVersion < landlock.MinLandlockABI) {
			if checkRes.ABIVersion > 0 && checkRes.ABIVersion < landlock.MinLandlockABI {
				return nil, fmt.Errorf("%w: 目标主机 Landlock ABI v%d 低于最低安全要求 v%d（需要 Linux 6.2+ 以支持文件截断拦截）", ErrLandlockGateFailed, checkRes.ABIVersion, landlock.MinLandlockABI)
			}
			detail := checkRes.Message
			if detail == "" {
				detail = strings.TrimSpace(checkErr)
			}
			return nil, fmt.Errorf("%w: 目标主机不支持 Linux Landlock LSM（无法纳管使用，旧版 gw-runner 未被替换）: %s", ErrLandlockGateFailed, detail)
		}
		if isGateExit {
			detail := strings.TrimSpace(checkErr)
			if detail == "" {
				detail = strings.TrimSpace(checkOut)
			}
			return nil, fmt.Errorf("%w: 目标主机不支持 Linux Landlock LSM（旧版 gw-runner 未被替换）: %s", ErrLandlockGateFailed, detail)
		}
		detail := strings.TrimSpace(checkErr)
		if detail == "" && err != nil {
			detail = err.Error()
		} else if detail == "" && parseErr != nil {
			detail = fmt.Sprintf("解析 --check 输出失败: %s", strings.TrimSpace(checkOut))
		}
		return nil, fmt.Errorf("检测暂存 gw-runner 异常（未修改旧版 gw-runner）: %s", detail)
	}
	runnerVersion := strings.TrimSpace(checkRes.Version)
	if runnerVersion == "" {
		runnerVersion = landlock.RunnerVersion
	}

	// 4. Deterministic authorized_keys check: ONLY write authorized_keys when the remote host
	//    definitely lacks execUser (exit 10) or lacks this exact persisted public key (exit 11).
	//    Timeouts, sudo failures (exit 12), or grep errors never trigger a rewrite.
	marker := sshAuthMarker(host.ID)
	authLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(execSigner.PublicKey()))) + " " + marker
	checkAKCmd := fmt.Sprintf("sh -s -- %s", shellQuote(authLine))
	_, checkAKStderr, checkAKErr := runSimpleSSH(pctx, client, checkAKCmd, []byte(buildCheckAuthorizedKeyScript(execUser, sudo)))
	needInstallAK := false
	if checkAKErr != nil {
		var akExitErr *ssh.ExitError
		if errors.As(checkAKErr, &akExitErr) && (akExitErr.ExitStatus() == 10 || akExitErr.ExitStatus() == 11) {
			needInstallAK = true
		} else {
			cleanupStage()
			return nil, fmt.Errorf("检查远端执行用户 %q 的 authorized_keys 失败（未修改密钥和旧版 gw-runner）: %v %s", execUser, checkAKErr, strings.TrimSpace(checkAKStderr))
		}
	}
	if needInstallAK {
		tmpAKPath := fmt.Sprintf("/tmp/.agw-ak.%d", nonce)
		if _, stderr, err := runSimpleSSH(pctx, client, fmt.Sprintf("umask 077 && cat > %s", shellQuote(tmpAKPath)), []byte(authLine+"\n")); err != nil {
			cleanupStage()
			return nil, fmt.Errorf("上传执行账号公钥临时文件失败: %s", strings.TrimSpace(stderr))
		}
		setupCmd := fmt.Sprintf("sh -s -- %s %s", shellQuote(marker), shellQuote(tmpAKPath))
		if _, stderr, err := runSimpleSSH(pctx, client, setupCmd, []byte(buildAuthorizedKeysScript(execUser, sudo))); err != nil {
			cleanupStage()
			_, _, _ = runSimpleSSH(pctx, client, fmt.Sprintf("rm -f %s", shellQuote(tmpAKPath)), nil)
			if isExecUserSecurityExit(err) {
				return nil, fmt.Errorf("%w: 低权限执行用户 %q 安全校验失败（要求非 UID/GID 0、非 root 组且无免密 sudo/doas）: %s", ErrExecUserSecurityFailed, execUser, strings.TrimSpace(stderr))
			}
			return nil, fmt.Errorf("创建/配置低权限执行用户 %q 失败: %s", execUser, strings.TrimSpace(stderr))
		}
	}

	// 4b. ALWAYS verify execUser is non-UID-0 and lacks passwordless sudo, even when authorized_keys already matched.
	if _, stderr, err := runSimpleSSH(pctx, client, "sh -s", []byte(buildVerifyExecUserScript(execUser, sudo))); err != nil {
		cleanupStage()
		if isExecUserSecurityExit(err) {
			return nil, fmt.Errorf("%w: 低权限执行用户 %q 安全校验失败（要求非 UID/GID 0、非 root 组且无免密 sudo/doas）: %s", ErrExecUserSecurityFailed, execUser, strings.TrimSpace(stderr))
		}
		if isExecUserUnverifiableExit(err) {
			return nil, fmt.Errorf("无法核实低权限执行用户 %q 的 sudo/doas 权限: %s", execUser, strings.TrimSpace(stderr))
		}
		return nil, fmt.Errorf("执行用户 %q 安全复检通信或执行异常: %v %s", execUser, err, strings.TrimSpace(stderr))
	}

	// 5. Back up existing runner (if any) and atomically swap the verified staged binary into place.
	if _, stderr, err := runSimpleSSH(pctx, client, buildSwapRunnerScript(sudo, stagePath, runnerPath, backupPath), nil); err != nil {
		_, _, _ = runSimpleSSH(pctx, client, fmt.Sprintf("%srm -f %s %s", sudo, shellQuote(stagePath), shellQuote(backupPath)), nil)
		return nil, fmt.Errorf("替换 gw-runner 到 %s 失败: %s", runnerPath, strings.TrimSpace(stderr))
	}

	// 6. Post-swap verification as unprivileged ExecUser. On failure, automatically roll back the
	//    previous gw-runner binary (or remove fresh install) and never rewrite authorized_keys.
	if err := verifyExecUserRunner(pctx, addr, execUser, execSigner, pinnedFP, runnerPath); err != nil {
		rbCtx, rbCancel := context.WithTimeout(context.Background(), 10*time.Second)
		rbOut, rbStderr, rbErr := runSimpleSSH(rbCtx, client, buildRollbackRunnerScript(sudo, backupPath, runnerPath), nil)
		rbCancel()
		rollbackNote := "已自动回滚旧版 gw-runner"
		if rbErr != nil {
			rollbackNote = fmt.Sprintf("自动回滚/清理 gw-runner 失败（请人工检查 %s 与备份 %s）: %v %s", runnerPath, backupPath, rbErr, strings.TrimSpace(rbStderr))
		} else if strings.Contains(rbOut, "REMOVED_FRESH") {
			rollbackNote = "无旧版备份，已自动清理本次首次安装的 gw-runner"
		}
		return nil, fmt.Errorf("%w（%s）", err, rollbackNote)
	}
	_, _, _ = runSimpleSSH(pctx, client, fmt.Sprintf("%srm -f %s", sudo, shellQuote(backupPath)), nil)

	return &SSHProvisionResult{
		Arch:          arch,
		LandlockABI:   checkRes.ABIVersion,
		RunnerVersion: runnerVersion,
		ExecUser:      execUser,
		RunnerPath:    runnerPath,
		LatencyMs:     time.Since(start).Milliseconds(),
		Message:       fmt.Sprintf("纳管成功：Linux/%s，Landlock ABI v%d，gw-runner v%s 已安装至 %s（执行用户 %s，密钥保持不变）", arch, checkRes.ABIVersion, runnerVersion, runnerPath, execUser),
	}, nil
}

func verifyExecUserRunner(ctx context.Context, addr, execUser string, execSigner ssh.Signer, pinnedFP, runnerPath string) error {
	execClient, _, err := dialSSHStrict(ctx, addr, execUser, []ssh.AuthMethod{ssh.PublicKeys(execSigner)}, pinnedFP, 10*time.Second)
	if err != nil {
		return fmt.Errorf("低权限执行用户 %q SSH 密钥验证失败: %v", execUser, err)
	}
	defer execClient.Close()
	if scOut, scErr, scFail := runSimpleSSH(ctx, execClient, execUserSelfCheckScript, nil); scFail != nil {
		if isExecUserSecurityExit(scFail) {
			return fmt.Errorf("%w: 低权限执行用户 %q 自检失败（要求非 UID/GID 0、非 root 组且无免密 sudo/doas）: %s %s", ErrExecUserSecurityFailed, execUser, strings.TrimSpace(scOut), strings.TrimSpace(scErr))
		}
		return fmt.Errorf("低权限执行用户 %q 身份自检异常: %v %s %s", execUser, scFail, strings.TrimSpace(scOut), strings.TrimSpace(scErr))
	}
	out, stderr, err := runSimpleSSH(ctx, execClient, fmt.Sprintf("%s --check", shellQuote(runnerPath)), nil)
	if err != nil {
		var exitErr *ssh.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitStatus() == landlock.ExitLandlockUnsupported {
			return fmt.Errorf("%w: 执行用户 %q 运行 gw-runner --check 被 Landlock 拒绝: %s %s", ErrLandlockGateFailed, execUser, strings.TrimSpace(out), strings.TrimSpace(stderr))
		}
		return fmt.Errorf("执行用户 %q 运行 gw-runner --check 失败: %s %s", execUser, strings.TrimSpace(out), strings.TrimSpace(stderr))
	}
	return nil
}

// CheckSSHHostRunner connects as the unprivileged ExecUser with the pinned HostKeyFP
// and invokes `<runnerPath> --check` to inspect the live remote gw-runner version and ABI.
func CheckSSHHostRunner(ctx context.Context, host *db.SSHHost, sec *db.SSHHostSecret) (*landlock.CheckResult, error) {
	pinnedFP := strings.TrimSpace(host.HostKeyFP)
	if pinnedFP == "" {
		return nil, errors.New("主机尚未绑定 SSH 指纹")
	}
	if strings.TrimSpace(sec.ExecPrivateKey) == "" {
		return nil, errors.New("缺少低权限执行账号密钥，请重新执行纳管")
	}
	runnerPath := strings.TrimSpace(host.RunnerPath)
	if runnerPath == "" {
		runnerPath = "/usr/local/bin/gw-runner"
	}
	if !strings.HasPrefix(runnerPath, "/") || strings.ContainsAny(runnerPath, " \t\r\n'\"$`;&|") {
		return nil, fmt.Errorf("非法的 gw-runner 路径: %q", runnerPath)
	}
	execSigner, err := ssh.ParsePrivateKey([]byte(sec.ExecPrivateKey))
	if err != nil {
		return nil, fmt.Errorf("解析执行账号私钥失败: %v", err)
	}
	port := host.Port
	if port <= 0 {
		port = 22
	}
	addr := fmt.Sprintf("%s:%d", host.Host, port)
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client, _, err := dialSSHStrict(cctx, addr, host.ExecUser, []ssh.AuthMethod{ssh.PublicKeys(execSigner)}, pinnedFP, 10*time.Second)
	if err != nil {
		if errors.Is(err, errFingerprintMismatch) {
			return nil, errors.New("主机指纹不匹配，已中止版本检测")
		}
		return nil, fmt.Errorf("连接执行账号 %q 失败: %s", host.ExecUser, crypto.RedactSecrets(err.Error(), sec.ExecPrivateKey))
	}
	defer client.Close()
	if scOut, scErr, scFail := runSimpleSSH(cctx, client, execUserSelfCheckScript, nil); scFail != nil {
		if isExecUserSecurityExit(scFail) {
			return nil, fmt.Errorf("%w: 低权限执行用户 %q 自检失败（要求非 UID/GID 0、非 root 组且无免密 sudo/doas）: %s %s", ErrExecUserSecurityFailed, host.ExecUser, strings.TrimSpace(scOut), strings.TrimSpace(scErr))
		}
		return nil, fmt.Errorf("低权限执行用户 %q 身份复检异常: %v %s %s", host.ExecUser, scFail, strings.TrimSpace(scOut), strings.TrimSpace(scErr))
	}

	out, stderr, runErr := runSimpleSSH(cctx, client, fmt.Sprintf("%s --check", shellQuote(runnerPath)), nil)
	var res landlock.CheckResult
	parseErr := json.Unmarshal([]byte(strings.TrimSpace(out)), &res)
	if runErr != nil && parseErr != nil {
		detail := strings.TrimSpace(stderr)
		if detail == "" {
			detail = strings.TrimSpace(out)
		}
		if detail == "" {
			detail = runErr.Error()
		}
		return nil, fmt.Errorf("检测远端 gw-runner 失败: %s", detail)
	}
	if parseErr != nil {
		return nil, fmt.Errorf("无法解析 gw-runner --check 输出: %s", strings.TrimSpace(out))
	}
	return &res, nil
}

// RemoveManagedSSHKey performs a best-effort removal of only this host's managed
// authorized_keys entry using the admin account and pinned HostKeyFP.
func RemoveManagedSSHKey(ctx context.Context, host *db.SSHHost, sec *db.SSHHostSecret) error {
	pinnedFP := strings.TrimSpace(host.HostKeyFP)
	if pinnedFP == "" || sec == nil {
		return nil
	}
	auth, err := buildAdminAuthMethods(host.AuthType, sec)
	if err != nil {
		return err
	}
	port := host.Port
	if port <= 0 {
		port = 22
	}
	execUser := strings.TrimSpace(host.ExecUser)
	if execUser == "" || execUser == "root" || !reSafeLinuxUser.MatchString(execUser) {
		return nil
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addr := fmt.Sprintf("%s:%d", host.Host, port)
	client, _, err := dialSSHStrict(rctx, addr, host.AdminUser, auth, pinnedFP, 5*time.Second)
	if err != nil {
		return fmt.Errorf("连接远端清理托管公钥失败: %s", crypto.RedactSecrets(err.Error(), sec.AdminPassword, sec.AdminPassphrase))
	}
	defer client.Close()
	sudo := ""
	if host.AdminUser != "root" {
		sudo = "sudo -n "
	}
	cmd := fmt.Sprintf("sh -s -- %s", shellQuote(sshAuthMarker(host.ID)))
	if _, stderr, err := runSimpleSSH(rctx, client, cmd, []byte(buildRemoveManagedKeyScript(execUser, sudo))); err != nil {
		return fmt.Errorf("清理远端托管公钥失败: %s", strings.TrimSpace(stderr))
	}
	return nil
}
