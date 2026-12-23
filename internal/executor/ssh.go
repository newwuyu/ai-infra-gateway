package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/landlock"
	"ai-infra-gateway/internal/policy"

	"golang.org/x/crypto/ssh"
)

type SSHExecResult struct {
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	ExitCode  int    `json:"exit_code"`
	Truncated bool   `json:"truncated,omitempty"`
	Sandbox   string `json:"sandbox"` // always "landlock"
}

type limitedBuffer struct {
	buf       bytes.Buffer
	maxBytes  int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.maxBytes <= 0 {
		return l.buf.Write(p)
	}
	remain := l.maxBytes - l.buf.Len()
	if remain <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > remain {
		_, err := l.buf.Write(p[:remain])
		l.truncated = true
		return len(p), err
	}
	return l.buf.Write(p)
}

func DecryptSSHHostSecret(c *crypto.Cipher, host *db.SSHHost) (*db.SSHHostSecret, []byte, error) {
	if host.SecretEnc == "" {
		return &db.SSHHostSecret{}, nil, nil
	}
	raw, err := c.Decrypt(host.SecretEnc, "ssh_host:"+host.ID)
	if err != nil {
		return nil, nil, err
	}
	var sec db.SSHHostSecret
	if err := json.Unmarshal(raw, &sec); err != nil {
		crypto.ZeroBytes(raw)
		return nil, nil, fmt.Errorf("unmarshal ssh host secret: %w", err)
	}
	return &sec, raw, nil
}

// CheckSSHCredentials validates host readiness, runner path, and decryptable ExecPrivateKey
// without connecting to the remote host (used pre-approval-consumption).
func CheckSSHCredentials(c *crypto.Cipher, host *db.SSHHost) error {
	if !host.Ready || strings.TrimSpace(host.HostKeyFP) == "" || host.LandlockABI < landlock.MinLandlockABI {
		return fmt.Errorf("该 SSH 主机尚未通过 Landlock ABI v%d+ 纳管初始化，禁止执行命令", landlock.MinLandlockABI)
	}
	runner := strings.TrimSpace(host.RunnerPath)
	if runner == "" || strings.ContainsAny(runner, " \t\r\n\x00'\";|&$`") {
		return fmt.Errorf("非法的 gw-runner 路径: %q", runner)
	}
	sec, rawSec, err := DecryptSSHHostSecret(c, host)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(rawSec)
	if strings.TrimSpace(sec.ExecPrivateKey) == "" {
		return errors.New("缺少低权限执行账号密钥，请重新执行主机纳管")
	}
	if _, err := ssh.ParsePrivateKey([]byte(sec.ExecPrivateKey)); err != nil {
		return fmt.Errorf("解析执行账号私钥失败: %v", err)
	}
	return nil
}

// ExecuteSSH executes a validated command strictly via the unprivileged ExecUser
// inside the Linux Landlock gw-runner sandbox. No non-Landlock fallback exists.
func ExecuteSSH(ctx context.Context, c *crypto.Cipher, host *db.SSHHost, cmd string, rules policy.SSHRules) (*SSHExecResult, error) {
	if !host.Ready || strings.TrimSpace(host.HostKeyFP) == "" || host.LandlockABI < landlock.MinLandlockABI {
		return nil, fmt.Errorf("该 SSH 主机尚未通过 Landlock ABI v%d+ 纳管初始化，禁止执行命令", landlock.MinLandlockABI)
	}
	runner := strings.TrimSpace(host.RunnerPath)
	if runner == "" || strings.ContainsAny(runner, " \t\r\n\x00'\";|&$`") {
		return nil, fmt.Errorf("非法的 gw-runner 路径: %q", runner)
	}

	sec, rawSec, err := DecryptSSHHostSecret(c, host)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(rawSec)

	if strings.TrimSpace(sec.ExecPrivateKey) == "" {
		return nil, errors.New("缺少低权限执行账号密钥，请重新执行主机纳管")
	}
	signer, err := ssh.ParsePrivateKey([]byte(sec.ExecPrivateKey))
	if err != nil {
		return nil, fmt.Errorf("解析执行账号私钥失败: %v", err)
	}

	timeout := time.Duration(rules.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	pinnedFP := strings.TrimSpace(host.HostKeyFP)
	cfg := &ssh.ClientConfig{
		User:    host.ExecUser,
		Auth:    []ssh.AuthMethod{ssh.PublicKeys(signer)},
		Timeout: timeout,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fp := ssh.FingerprintSHA256(key)
			if fp != pinnedFP {
				return fmt.Errorf("SSH 主机指纹不匹配（可能存在中间人风险）: 期望 %s, 实际 %s", pinnedFP, fp)
			}
			return nil
		},
	}

	addr := fmt.Sprintf("%s:%d", host.Host, host.Port)
	ectx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rawConn, err := (&net.Dialer{Timeout: timeout}).DialContext(ectx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("SSH TCP 连接失败: %s", crypto.RedactSecrets(err.Error(), sec.ExecPrivateKey))
	}
	defer rawConn.Close()
	if deadline, ok := ectx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(ectx, func() { _ = rawConn.Close() })
	defer stopCancel()

	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
	if err != nil {
		if ectx.Err() != nil {
			return nil, fmt.Errorf("SSH 握手/认证超时 (%s)", timeout)
		}
		return nil, fmt.Errorf("SSH 握手/认证失败: %s", crypto.RedactSecrets(err.Error(), sec.ExecPrivateKey))
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	reqBytes, err := json.Marshal(landlock.RunRequest{
		Command:    cmd,
		WorkingDir: strings.TrimSpace(rules.WorkingDir),
		PathRules:  rules.PathRules,
	})
	if err != nil {
		return nil, err
	}

	sess, err := client.NewSession()
	if err != nil {
		if ectx.Err() != nil {
			return nil, fmt.Errorf("创建 SSH 会话超时 (%s)", timeout)
		}
		return nil, fmt.Errorf("创建 SSH 会话失败: %v", err)
	}
	defer sess.Close()

	maxBytes := rules.MaxOutputBytes
	if maxBytes <= 0 {
		maxBytes = 65536
	}
	stdout := &limitedBuffer{maxBytes: maxBytes}
	stderr := &limitedBuffer{maxBytes: maxBytes}
	sess.Stdin = bytes.NewReader(reqBytes)
	sess.Stdout = stdout
	sess.Stderr = stderr

	done := make(chan error, 1)
	go func() { done <- sess.Run(runner) }()
	var runErr error
	select {
	case <-ectx.Done():
		_ = sess.Close()
		_ = client.Close()
		<-done
		return nil, fmt.Errorf("SSH 命令执行超时 (%s)", timeout)
	case runErr = <-done:
	}

	exitCode := 0
	if runErr != nil {
		var exitErr *ssh.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitStatus()
			errOut := strings.TrimSpace(stderr.buf.String())
			if exitCode == landlock.ExitLandlockUnsupported &&
				(strings.Contains(errOut, landlock.RunnerErrorPrefix) || strings.Contains(errOut, "LANDLOCK_UNSUPPORTED:")) {
				return nil, fmt.Errorf("Landlock 沙盒拒绝启动: %s", crypto.RedactSecrets(errOut, sec.AdminPassword, sec.AdminPassphrase))
			}
			if exitCode == 127 &&
				(strings.Contains(errOut, "gw-runner") || strings.Contains(errOut, runner)) &&
				(strings.Contains(strings.ToLower(errOut), "not found") || strings.Contains(strings.ToLower(errOut), "no such file")) {
				return nil, fmt.Errorf("目标机缺少 gw-runner (%s)，请重新纳管主机", runner)
			}
		} else {
			return nil, fmt.Errorf("gw-runner 执行异常: %s", crypto.RedactSecrets(runErr.Error(), sec.ExecPrivateKey))
		}
	}

	return &SSHExecResult{
		Stdout:    crypto.RedactSecrets(stdout.buf.String(), sec.AdminPassword, sec.AdminPassphrase),
		Stderr:    crypto.RedactSecrets(stderr.buf.String(), sec.AdminPassword, sec.AdminPassphrase),
		ExitCode:  exitCode,
		Truncated: stdout.truncated || stderr.truncated,
		Sandbox:   "landlock",
	}, nil
}
