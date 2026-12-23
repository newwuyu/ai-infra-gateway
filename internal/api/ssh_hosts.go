package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/executor"
	"ai-infra-gateway/internal/landlock"
	"ai-infra-gateway/internal/provision"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
)

type sshHostSecretInput struct {
	AdminPassword        string `json:"admin_password"`
	AdminPrivateKey      string `json:"admin_private_key"`
	AdminPassphrase      string `json:"admin_passphrase"`
	ClearAdminPassphrase bool   `json:"clear_admin_passphrase"`
}

type sshHostPayload struct {
	Name             string             `json:"name" binding:"required"`
	Env              string             `json:"env"`
	Host             string             `json:"host" binding:"required"`
	Port             int                `json:"port"`
	AdminUser        string             `json:"admin_user" binding:"required"`
	AuthType         string             `json:"auth_type"`
	ExecUser         string             `json:"exec_user"`
	RunnerPath       string             `json:"runner_path"`
	ResetFingerprint bool               `json:"reset_fingerprint"`
	Description      string             `json:"description"`
	Secret           sshHostSecretInput `json:"secret"`
}

func buildSSHSecretMeta(sec *db.SSHHostSecret) string {
	meta := db.SSHHostSecretMeta{
		HasAdminPassword:   sec.AdminPassword != "",
		HasAdminPrivateKey: sec.AdminPrivateKey != "",
		HasAdminPassphrase: sec.AdminPassphrase != "",
		HasExecKey:         sec.ExecPrivateKey != "",
		UpdatedAt:          time.Now().Format(time.RFC3339),
	}
	b, _ := json.Marshal(meta)
	return string(b)
}

func (s *Server) listSSHHosts(c *gin.Context) {
	var items []db.SSHHost
	if err := s.gdb.Order("created_at DESC").Find(&items).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询 SSH 主机失败"})
		return
	}
	for i := range items {
		if items[i].Ready && s.gw.Held("ssh:"+items[i].ID) {
			items[i].Ready = false
			items[i].LastCheckMsg = "主机状态待核对，请重新纳管"
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"items":                   items,
		"expected_runner_version": landlock.RunnerVersion,
	})
}

func (s *Server) createSSHHost(c *gin.Context) {
	var body sshHostPayload
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请完整填写 SSH 主机必填项"})
		return
	}
	env := strings.ToLower(strings.TrimSpace(body.Env))
	if env == "" {
		env = "dev"
	}
	port := body.Port
	if port <= 0 {
		port = 22
	}
	authType := strings.ToLower(strings.TrimSpace(body.AuthType))
	if authType == "" {
		if body.Secret.AdminPrivateKey != "" {
			authType = "private_key"
		} else {
			authType = "password"
		}
	}
	execUser := strings.TrimSpace(body.ExecUser)
	if execUser == "" {
		execUser = "agw_exec"
	}
	if execUser == "root" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "低权限执行用户名不能为 root"})
		return
	}
	if strings.EqualFold(execUser, strings.TrimSpace(body.AdminUser)) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "低权限执行用户名不能与管理账号相同，请使用独立的低权限用户（如 agw_exec）"})
		return
	}
	runnerPath := normalizeRunnerPath(body.RunnerPath)
	if runnerPath == "" {
		runnerPath = "/usr/local/bin/gw-runner"
	}
	var dupCount int64
	s.gdb.Model(&db.SSHHost{}).
		Where("host = ? AND port = ? AND exec_user = ? AND runner_path = ?", strings.TrimSpace(body.Host), port, execUser, runnerPath).
		Count(&dupCount)
	if dupCount > 0 {
		c.JSON(http.StatusConflict, gin.H{"error": "已存在指向同一主机地址、端口、执行用户和 Runner 路径的 SSH 记录"})
		return
	}

	id := uuid.NewString()
	sec := db.SSHHostSecret{
		AdminPassword:   body.Secret.AdminPassword,
		AdminPrivateKey: body.Secret.AdminPrivateKey,
		AdminPassphrase: body.Secret.AdminPassphrase,
	}
	secJSON, _ := json.Marshal(sec)
	defer crypto.ZeroBytes(secJSON)
	enc, err := s.cipher.Encrypt(secJSON, "ssh_host:"+id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "加密凭证失败"})
		return
	}

	host := db.SSHHost{
		ID:          id,
		Name:        strings.TrimSpace(body.Name),
		Env:         env,
		Host:        strings.TrimSpace(body.Host),
		Port:        port,
		AdminUser:   strings.TrimSpace(body.AdminUser),
		AuthType:    authType,
		SecretEnc:   enc,
		SecretMeta:  buildSSHSecretMeta(&sec),
		ExecUser:    execUser,
		RunnerPath:  runnerPath,
		Ready:       false, // Must pass fingerprint + Landlock + gw-runner provisioning.
		Description: strings.TrimSpace(body.Description),
	}
	if err := s.gdb.Create(&host).Error; err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "constraint") {
			c.JSON(http.StatusConflict, gin.H{"error": "已存在重复的 SSH 主机记录（逻辑名或地址/端口/执行用户/Runner 路径冲突）"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "创建 SSH 主机失败"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"item": host})
}

func sameKeys(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// lockSSHHostResources acquires locks for the SSH host ID, its current endpoint/runner keys,
// and any extraKeys (e.g. target keys during update), re-verifying inside the lock so two
// records sharing the same (host, port, runner_path) or exec_user strictly serialize.
func (s *Server) lockSSHHostResources(id string, extraKeys ...string) (func(), db.SSHHost, int, string) {
	for attempt := 0; attempt < 4; attempt++ {
		var pre db.SSHHost
		if err := s.gdb.First(&pre, "id = ?", id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, db.SSHHost{}, http.StatusNotFound, "SSH 主机不存在"
			}
			return nil, db.SSHHost{}, http.StatusInternalServerError, "查询 SSH 主机失败"
		}
		preKeys := sshResourceKeys(&pre)
		allKeys := make([]string, 0, len(preKeys)+len(extraKeys))
		allKeys = append(allKeys, preKeys...)
		allKeys = append(allKeys, extraKeys...)
		unlock := s.lockKeys(allKeys...)

		var cur db.SSHHost
		if err := s.gdb.First(&cur, "id = ?", id).Error; err != nil {
			unlock()
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, db.SSHHost{}, http.StatusNotFound, "SSH 主机不存在"
			}
			return nil, db.SSHHost{}, http.StatusInternalServerError, "查询 SSH 主机失败"
		}
		if sameKeys(preKeys, sshResourceKeys(&cur)) {
			return unlock, cur, 0, ""
		}
		unlock()
	}
	return nil, db.SSHHost{}, http.StatusConflict, "SSH 主机配置正在并发变更，请稍后重试"
}

func (s *Server) updateSSHHost(c *gin.Context) {
	id := c.Param("id")
	var body sshHostPayload
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数无效"})
		return
	}
	nextHost := strings.TrimSpace(body.Host)
	nextPort := body.Port
	nextExecUser := strings.TrimSpace(body.ExecUser)
	nextRunnerPath := normalizeRunnerPath(body.RunnerPath)
	nextTmp := db.SSHHost{ID: id, Host: nextHost, Port: nextPort, ExecUser: nextExecUser, RunnerPath: nextRunnerPath}
	unlock, host, lockCode, lockMsg := s.lockSSHHostResources(id, sshResourceKeys(&nextTmp)...)
	if lockCode != 0 {
		c.JSON(lockCode, gin.H{"error": lockMsg})
		return
	}
	defer unlock()

	execUser := nextExecUser
	if execUser == "" {
		execUser = host.ExecUser
	}
	if execUser == "root" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "低权限执行用户名不能为 root"})
		return
	}
	nextAdminUser := strings.TrimSpace(body.AdminUser)
	if strings.EqualFold(execUser, nextAdminUser) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "低权限执行用户名不能与管理账号相同，请使用独立的低权限用户（如 agw_exec）"})
		return
	}
	if nextPort <= 0 {
		nextPort = host.Port
	}
	if nextRunnerPath == "" {
		nextRunnerPath = normalizeRunnerPath(host.RunnerPath)
	}
	var dupCount int64
	s.gdb.Model(&db.SSHHost{}).
		Where("id != ? AND host = ? AND port = ? AND exec_user = ? AND runner_path = ?", host.ID, nextHost, nextPort, execUser, nextRunnerPath).
		Count(&dupCount)
	if dupCount > 0 {
		c.JSON(http.StatusConflict, gin.H{"error": "已存在指向同一主机地址、端口、执行用户和 Runner 路径的其他 SSH 记录"})
		return
	}

	sec, rawSec, err := executor.DecryptSSHHostSecret(s.cipher, &host)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "解密现有凭证失败"})
		return
	}
	defer crypto.ZeroBytes(rawSec)

	secretChanged := false
	if body.Secret.AdminPassword != "" {
		sec.AdminPassword = body.Secret.AdminPassword
		secretChanged = true
	}
	if body.Secret.AdminPrivateKey != "" {
		sec.AdminPrivateKey = body.Secret.AdminPrivateKey
		secretChanged = true
	}
	if body.Secret.ClearAdminPassphrase {
		if sec.AdminPassphrase != "" {
			sec.AdminPassphrase = ""
			secretChanged = true
		}
	} else if body.Secret.AdminPassphrase != "" {
		sec.AdminPassphrase = body.Secret.AdminPassphrase
		secretChanged = true
	}

	updates := map[string]any{
		"name":           strings.TrimSpace(body.Name),
		"env":            strings.TrimSpace(body.Env),
		"host":           nextHost,
		"port":           nextPort,
		"admin_user":     nextAdminUser,
		"exec_user":      execUser,
		"runner_path":    nextRunnerPath,
		"description":    strings.TrimSpace(body.Description),
		"config_version": gorm.Expr("config_version + 1"),
	}
	if body.AuthType != "" {
		updates["auth_type"] = strings.TrimSpace(body.AuthType)
	}
	hostChanged := nextHost != host.Host || nextPort != host.Port || body.ResetFingerprint
	execChanged := execUser != host.ExecUser || nextRunnerPath != normalizeRunnerPath(host.RunnerPath)
	// Reset readiness & fingerprint if host/port changed (or reset requested), or reset readiness if exec config changed.
	if hostChanged {
		updates["host_key_fp"] = ""
		updates["ready"] = false
		updates["landlock_abi"] = 0
		updates["runner_version"] = ""
		updates["arch"] = ""
		updates["last_check_status"] = ""
		updates["last_check_msg"] = ""
		updates["last_check_at"] = nil
	} else if execChanged {
		updates["ready"] = false
	}
	if secretChanged {
		b, err := json.Marshal(sec)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "序列化凭证失败"})
			return
		}
		defer crypto.ZeroBytes(b)
		enc, err := s.cipher.Encrypt(b, "ssh_host:"+host.ID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "加密凭证失败"})
			return
		}
		updates["secret_enc"] = enc
		updates["secret_meta"] = buildSSHSecretMeta(sec)
	}

	if err := s.gdb.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&host).Updates(updates).Error; err != nil {
			return err
		}
		if hostChanged || execChanged {
			if err := tx.Model(&db.ApprovalRequest{}).
				Where("target_type = ? AND target_id = ? AND status IN ?", "ssh", host.ID, []string{"pending", "approved"}).
				Updates(map[string]any{
					"status":  "expired",
					"comment": "SSH 主机连接或执行配置已变更，原审批作废",
				}).Error; err != nil {
				return err
			}
			if err := tx.Model(&db.Policy{}).
				Where("target_type = 'ssh' AND target_id = ?", host.ID).
				Update("enabled", false).Error; err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "constraint") {
			c.JSON(http.StatusConflict, gin.H{"error": "已存在重复的 SSH 主机记录（逻辑名或地址/端口/执行用户/Runner 路径冲突）"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "更新 SSH 主机失败"})
		return
	}
	_ = s.gdb.First(&host, "id = ?", id).Error
	host.Ready = host.Ready && !s.gw.Held("ssh:"+id)
	c.JSON(http.StatusOK, gin.H{"item": host})
}

func (s *Server) deleteSSHHost(c *gin.Context) {
	id := c.Param("id")
	unlock, host, lockCode, lockMsg := s.lockSSHHostResources(id)
	if lockCode != 0 {
		c.JSON(lockCode, gin.H{"error": lockMsg})
		return
	}
	defer unlock()

	var savedSec *db.SSHHostSecret
	var rawSec []byte
	var decryptErr error
	if strings.TrimSpace(host.HostKeyFP) != "" {
		sec, raw, decErr := executor.DecryptSSHHostSecret(s.cipher, &host)
		if decErr != nil {
			decryptErr = decErr
		} else {
			savedSec = sec
			rawSec = raw
		}
	}
	if rawSec != nil {
		defer crypto.ZeroBytes(rawSec)
	}

	// Commit local DB deletion FIRST so a failed DB transaction never removes remote authorized_keys.
	guard, err := s.gw.Guard("ssh:" + id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "无法暂停主机调度，已取消删除"})
		return
	}
	defer guard.Close()
	if err := guard.Commit(true, func(tx *gorm.DB) error {
		if err := tx.Where("target_type = 'ssh' AND target_id = ?", id).Delete(&db.Policy{}).Error; err != nil {
			return err
		}
		return tx.Delete(&db.SSHHost{}, "id = ?", id).Error
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除主机或清除调度暂停状态失败，已回滚"})
		return
	}

	cleanupWarn := ""
	if strings.TrimSpace(host.HostKeyFP) != "" {
		if decryptErr != nil {
			cleanupWarn = fmt.Sprintf("本地已删除，但解密管理凭证失败，无法自动清理远端托管公钥（请手工移除 %s:%d 用户 %s 的 authorized_keys 中含 ai-infra-gateway-managed:%s 的行）: %v", host.Host, host.Port, host.ExecUser, host.ID, decryptErr)
		} else if savedSec != nil {
			if rmErr := provision.RemoveManagedSSHKey(c.Request.Context(), &host, savedSec); rmErr != nil {
				cleanupWarn = fmt.Sprintf("本地已删除，但清理远端托管公钥失败（请手工移除 authorized_keys 中含 ai-infra-gateway-managed:%s 的行）: %v", host.ID, rmErr)
			}
		}
	}
	resp := gin.H{"message": "已删除"}
	if cleanupWarn != "" {
		resp["cleanup_warning"] = cleanupWarn
	}
	c.JSON(http.StatusOK, resp)
}

func (s *Server) probeSSHHost(c *gin.Context) {
	id := c.Param("id")
	var host db.SSHHost
	if err := s.gdb.First(&host, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSH 主机不存在"})
		return
	}
	origVersion := host.ConfigVersion
	sec, rawSec, err := executor.DecryptSSHHostSecret(s.cipher, &host)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "解密凭证失败"})
		return
	}
	defer crypto.ZeroBytes(rawSec)

	res, err := provision.ProbeSSHHost(c.Request.Context(), &host, sec)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"connected": false, "message": err.Error()})
		return
	}
	now := time.Now()
	status := "error"
	if res.Connected {
		status = "ok"
	} else if res.Fingerprint != "" && !res.MatchedSaved {
		status = "pending_trust"
	}
	tx := s.gdb.Model(&db.SSHHost{}).
		Where("id = ? AND config_version = ?", host.ID, origVersion).
		Updates(map[string]any{
			"last_check_status": status,
			"last_check_msg":    res.Message,
			"last_check_at":     &now,
		})
	if tx.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存探测状态失败"})
		return
	}
	if tx.RowsAffected == 0 {
		c.JSON(http.StatusConflict, gin.H{"connected": false, "stale": true, "message": "探测期间主机配置已变更，已丢弃过期探测结果，请重新探测"})
		return
	}
	var refreshed db.SSHHost
	_ = s.gdb.First(&refreshed, "id = ?", host.ID).Error
	c.JSON(http.StatusOK, gin.H{
		"connected":       res.Connected,
		"fingerprint":     res.Fingerprint,
		"matched_saved":   res.MatchedSaved,
		"latency_ms":      res.LatencyMs,
		"message":         res.Message,
		"config_version":  origVersion,
		"host_updated_at": refreshed.UpdatedAt.Format(time.RFC3339Nano),
	})
}

func (s *Server) trustAndProvisionSSHHost(c *gin.Context) {
	id := c.Param("id")
	var body struct {
		Fingerprint           string `json:"fingerprint" binding:"required"`
		ExpectedConfigVersion int64  `json:"expected_config_version"`
		ExpectedUpdatedAt     string `json:"expected_updated_at"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "缺少 fingerprint"})
		return
	}
	fp := strings.TrimSpace(body.Fingerprint)
	if !strings.HasPrefix(fp, "SHA256:") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "指纹格式应为 SHA256:..."})
		return
	}
	if body.ExpectedConfigVersion <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "缺少探测配置版本号 expected_config_version，请先重新探测主机指纹"})
		return
	}
	var host db.SSHHost
	host.ID = id
	s.runSSHProvisionWithFP(c, &host, fp, body.ExpectedConfigVersion, strings.TrimSpace(body.ExpectedUpdatedAt))
}

func (s *Server) provisionSSHHost(c *gin.Context) {
	id := c.Param("id")
	var host db.SSHHost
	if err := s.gdb.First(&host, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSH 主机不存在"})
		return
	}
	s.runSSHProvisionWithFP(c, &host, "", 0, "")
}

func (s *Server) provisionSingleSSHHost(ctx context.Context, host *db.SSHHost) (*provision.SSHProvisionResult, int, string) {
	res, code, _, msg := s.provisionSingleSSHHostOpts(ctx, host, "", 0, "", false)
	return res, code, msg
}

func (s *Server) provisionSingleSSHHostOpts(ctx context.Context, host *db.SSHHost, bindFP string, expectedConfigVersion int64, expectedUpdatedAt string, onlyIfOutdated bool) (*provision.SSHProvisionResult, int, bool, string) {
	// Serialize concurrent provision/upgrade/trust calls across host ID AND shared remote
	// (host, port, exec_user) / (host, port, runner_path) resources.
	unlock, lockedHost, lockCode, lockMsg := s.lockSSHHostResources(host.ID)
	if lockCode != 0 {
		return nil, lockCode, false, lockMsg
	}
	defer unlock()
	*host = lockedHost
	wasHeld := s.gw.Held("ssh:" + host.ID)
	host.Ready = host.Ready && !wasHeld
	if onlyIfOutdated {
		if !host.Ready || strings.TrimSpace(host.HostKeyFP) == "" || !provision.IsOutdatedSemver(host.RunnerVersion, landlock.RunnerVersion) {
			return nil, http.StatusOK, true, fmt.Sprintf("主机当前状态或版本（v%s）无需升级，已跳过", host.RunnerVersion)
		}
	}
	if bindFP != "" && expectedConfigVersion > 0 && host.ConfigVersion != expectedConfigVersion {
		return nil, http.StatusConflict, false, "主机配置在探测后已变更，请重新探测指纹后再绑定"
	}
	if expectedUpdatedAt != "" {
		expTime, parseErr := time.Parse(time.RFC3339Nano, expectedUpdatedAt)
		if parseErr != nil {
			expTime, parseErr = time.Parse(time.RFC3339, expectedUpdatedAt)
		}
		if parseErr != nil || !host.UpdatedAt.Equal(expTime) {
			return nil, http.StatusConflict, false, "主机配置在探测后已变更，请重新探测指纹后再绑定"
		}
	}
	if bindFP != "" {
		if err := s.gdb.Model(host).Updates(map[string]any{
			"host_key_fp":       bindFP,
			"ready":             false,
			"config_version":    gorm.Expr("config_version + 1"),
			"last_check_status": "provisioning",
			"last_check_msg":    "已绑定指纹，正在检测 Landlock 并部署 gw-runner...",
		}).Error; err != nil {
			return nil, http.StatusInternalServerError, false, "绑定指纹失败"
		}
		host.HostKeyFP = bindFP
		host.Ready = false
	}

	var (
		sec      *db.SSHHostSecret
		rawSec   []byte
		prepCode int
		prepMsg  string
	)
	if err := s.gdb.Transaction(func(tx *gorm.DB) error {
		if err := tx.First(host, "id = ?", host.ID).Error; err != nil {
			prepCode = http.StatusNotFound
			prepMsg = "SSH 主机不存在"
			return err
		}
		var decErr error
		sec, rawSec, decErr = executor.DecryptSSHHostSecret(s.cipher, host)
		if decErr != nil {
			prepCode = http.StatusInternalServerError
			prepMsg = "解密凭证失败"
			return decErr
		}

		// Persist a valid exec key in DB BEFORE touching the remote host so remote
		// authorized_keys can never contain a key that failed to save locally.
		// Existing valid keys are reused on upgrade (zero rotation).
		needNewKey := strings.TrimSpace(sec.ExecPrivateKey) == ""
		if !needNewKey {
			if _, err := ssh.ParsePrivateKey([]byte(sec.ExecPrivateKey)); err != nil {
				needNewKey = true
			}
		}
		if !needNewKey {
			return nil
		}

		privPEM, err := provision.GenerateExecPrivateKeyPEM()
		if err != nil {
			prepCode = http.StatusInternalServerError
			prepMsg = err.Error()
			return err
		}
		sec.ExecPrivateKey = privPEM
		b, err := json.Marshal(sec)
		if err != nil {
			prepCode = http.StatusInternalServerError
			prepMsg = fmt.Sprintf("序列化执行账号密钥失败: %v", err)
			return err
		}
		defer crypto.ZeroBytes(b)
		enc, err := s.cipher.Encrypt(b, "ssh_host:"+host.ID)
		if err != nil {
			prepCode = http.StatusInternalServerError
			prepMsg = "加密执行密钥失败"
			return err
		}
		meta := buildSSHSecretMeta(sec)
		if err := tx.Model(host).Updates(map[string]any{
			"secret_enc":  enc,
			"secret_meta": meta,
		}).Error; err != nil {
			prepCode = http.StatusInternalServerError
			prepMsg = fmt.Sprintf("保存执行账号密钥到数据库失败: %v", err)
			return err
		}
		host.SecretEnc = enc
		host.SecretMeta = meta
		return nil
	}); err != nil {
		crypto.ZeroBytes(rawSec)
		if prepCode == 0 {
			prepCode = http.StatusInternalServerError
			prepMsg = err.Error()
		}
		return nil, prepCode, false, prepMsg
	}
	defer crypto.ZeroBytes(rawSec)

	now := time.Now()
	guard, guardErr := s.gw.Guard("ssh:" + host.ID)
	if guardErr != nil {
		return nil, http.StatusInternalServerError, false, "保存调度暂停状态失败，已取消纳管"
	}
	defer guard.Close()
	res, err := s.sshProvisioner(ctx, host, sec, s.runnerFetcher)
	if err != nil {
		errUpdates := map[string]any{
			"last_check_status": "error",
			"last_check_msg":    err.Error(),
			"last_check_at":     &now,
		}
		// Demote readiness on unready hosts, Landlock gate failures, OR confirmed exec-user security failures (#38).
		// Always bump config_version on state change so older concurrent runner checks cannot overwrite it (#49).
		if !host.Ready || errors.Is(err, provision.ErrLandlockGateFailed) || errors.Is(err, provision.ErrExecUserSecurityFailed) {
			errUpdates["ready"] = false
			errUpdates["config_version"] = gorm.Expr("config_version + 1")
			if errors.Is(err, provision.ErrLandlockGateFailed) {
				errUpdates["landlock_abi"] = 0
			}
			if errors.Is(err, provision.ErrExecUserSecurityFailed) {
				errUpdates["last_check_status"] = "security_error"
			}
		}
		if uErr := s.gdb.Model(host).Updates(errUpdates).Error; uErr != nil {
			if _, demoted := errUpdates["ready"]; demoted {
				s.gw.Hold("ssh:" + host.ID)
			}
			return nil, http.StatusInternalServerError, false, "纳管失败且无法保存主机状态，请重新核查：" + err.Error()
		}
		if releaseErr := guard.Finish(false); releaseErr != nil {
			return nil, http.StatusInternalServerError, false, "纳管失败且无法解除临时调度暂停，请重新纳管：" + err.Error()
		}
		return nil, http.StatusOK, false, err.Error()
	}

	if err := s.gdb.Model(host).Updates(map[string]any{
		"arch":              res.Arch,
		"landlock_abi":      res.LandlockABI,
		"runner_version":    res.RunnerVersion,
		"exec_user":         res.ExecUser,
		"runner_path":       res.RunnerPath,
		"ready":             true,
		"config_version":    gorm.Expr("config_version + 1"),
		"last_check_status": "ok",
		"last_check_msg":    res.Message,
		"last_check_at":     &now,
	}).Error; err != nil {
		// A previously unready host is still blocked by its stored state.
		if host.Ready {
			s.gw.Hold("ssh:" + host.ID)
		}
		return nil, http.StatusInternalServerError, false, fmt.Sprintf("远端部署已完成，但保存主机状态到数据库失败: %v", err)
	}
	if err := guard.Finish(true); err != nil {
		return nil, http.StatusInternalServerError, false, "主机已验证，但解除调度暂停失败，请重试纳管"
	}
	_ = s.gdb.First(host, "id = ?", host.ID).Error
	return res, http.StatusOK, false, ""
}

func (s *Server) runSSHProvisionWithFP(c *gin.Context, host *db.SSHHost, bindFP string, expectedConfigVersion int64, expectedUpdatedAt string) {
	res, code, _, errMsg := s.provisionSingleSSHHostOpts(c.Request.Context(), host, bindFP, expectedConfigVersion, expectedUpdatedAt, false)
	if errMsg != "" {
		if code >= 400 {
			c.JSON(code, gin.H{"error": errMsg})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"ready":   false,
			"message": errMsg,
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ready":          true,
		"arch":           res.Arch,
		"landlock_abi":   res.LandlockABI,
		"runner_version": res.RunnerVersion,
		"exec_user":      res.ExecUser,
		"latency_ms":     res.LatencyMs,
		"message":        res.Message,
		"item":           host,
	})
}

func (s *Server) checkSSHHostRunner(c *gin.Context) {
	id := c.Param("id")
	unlock, host, lockCode, lockMsg := s.lockSSHHostResources(id)
	if lockCode != 0 {
		c.JSON(lockCode, gin.H{"error": lockMsg})
		return
	}
	defer unlock()

	origVersion := host.ConfigVersion
	origReady := host.Ready && !s.gw.Held("ssh:"+host.ID)
	sec, rawSec, err := executor.DecryptSSHHostSecret(s.cipher, &host)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "解密凭证失败"})
		return
	}
	defer crypto.ZeroBytes(rawSec)

	now := time.Now()
	guard, guardErr := s.gw.Guard("ssh:" + id)
	if guardErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存调度暂停状态失败，已取消复检"})
		return
	}
	defer guard.Close()
	checkRes, err := s.sshRunnerChecker(c.Request.Context(), &host, sec)
	if err != nil {
		errUpdates := map[string]any{
			"last_check_status": "error",
			"last_check_msg":    err.Error(),
			"last_check_at":     &now,
		}
		if errors.Is(err, provision.ErrExecUserSecurityFailed) || errors.Is(err, provision.ErrLandlockGateFailed) {
			errUpdates["ready"] = false
			errUpdates["config_version"] = gorm.Expr("config_version + 1")
			if errors.Is(err, provision.ErrExecUserSecurityFailed) {
				errUpdates["last_check_status"] = "security_error"
			}
		}
		tx := s.gdb.Model(&db.SSHHost{}).
			Where("id = ? AND config_version = ?", host.ID, origVersion).
			Updates(errUpdates)
		if tx.Error != nil {
			if _, demoted := errUpdates["ready"]; demoted {
				s.gw.Hold("ssh:" + host.ID)
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": "检查失败且无法保存主机状态，请重新核查：" + err.Error()})
			return
		} else if tx.RowsAffected == 0 {
			c.JSON(http.StatusConflict, gin.H{
				"ok":                      false,
				"stale":                   true,
				"expected_runner_version": landlock.RunnerVersion,
				"message":                 "检测期间主机配置或 Runner 状态已变更，已丢弃过期检测结果，请重新检测",
			})
			return
		}
		if releaseErr := guard.Finish(false); releaseErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "复检失败且无法解除临时调度暂停，请重新纳管：" + err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"ok":                      false,
			"expected_runner_version": landlock.RunnerVersion,
			"message":                 err.Error(),
		})
		return
	}

	version := strings.TrimSpace(checkRes.Version)
	checkReady := checkRes.Supported && checkRes.ABIVersion >= landlock.MinLandlockABI
	// #38: A runner check may demote readiness, never promote an unready host back to ready on its own.
	ready := origReady && checkReady
	_, validVer := provision.ParseSemver(version)
	outdated := provision.IsOutdatedSemver(version, landlock.RunnerVersion)
	status := "ok"
	msg := fmt.Sprintf("gw-runner v%s 正常运行（Landlock ABI v%d）", version, checkRes.ABIVersion)
	if !checkReady {
		status = "error"
		if checkRes.ABIVersion > 0 && checkRes.ABIVersion < landlock.MinLandlockABI {
			msg = fmt.Sprintf("Landlock ABI v%d 低于最低安全要求 v%d（需要 Linux 6.2+ 以拦截文件截断）", checkRes.ABIVersion, landlock.MinLandlockABI)
		} else {
			msg = checkRes.Message
		}
	} else if !origReady {
		status = "pending_provision"
		msg = fmt.Sprintf("检测到 gw-runner v%s，但主机当前未处于就绪状态（请重新执行纳管以完成身份与沙盒验证）", version)
	} else if !validVer {
		status = "unknown_version"
		msg = fmt.Sprintf("检测到远端 gw-runner 版本无法解析（%q，未纳入自动批量升级），最新为 v%s", version, landlock.RunnerVersion)
	} else if outdated {
		status = "outdated"
		msg = fmt.Sprintf("检测到 gw-runner 版本过期：远端 v%s → 最新 v%s，建议立即升级", version, landlock.RunnerVersion)
	} else if provision.CompareSemver(version, landlock.RunnerVersion) > 0 {
		msg = fmt.Sprintf("远端 gw-runner v%s 高于当前网关内置 v%s（不会自动降级）", version, landlock.RunnerVersion)
	}

	updates := map[string]any{
		"runner_version":    version,
		"landlock_abi":      checkRes.ABIVersion,
		"ready":             ready,
		"last_check_status": status,
		"last_check_msg":    msg,
		"last_check_at":     &now,
	}
	// #49: Bump config_version whenever readiness changes (e.g. demoted on low ABI) so any stale check cannot revert it.
	if ready != origReady {
		updates["config_version"] = gorm.Expr("config_version + 1")
	}
	tx := s.gdb.Model(&db.SSHHost{}).
		Where("id = ? AND config_version = ?", host.ID, origVersion).
		Updates(updates)
	if tx.Error != nil {
		if !ready {
			s.gw.Hold("ssh:" + host.ID)
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("检测已完成，但保存状态到数据库失败: %v", tx.Error)})
		return
	}
	if tx.RowsAffected == 0 {
		c.JSON(http.StatusConflict, gin.H{
			"ok":                      false,
			"stale":                   true,
			"expected_runner_version": landlock.RunnerVersion,
			"message":                 "检测期间主机配置已变更，已丢弃过期检测结果，请重新检测",
		})
		return
	}
	if err := guard.Finish(false); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "复检完成，但解除调度暂停失败，请重新纳管"})
		return
	}
	_ = s.gdb.First(&host, "id = ?", id).Error
	c.JSON(http.StatusOK, gin.H{
		"ok":                      ready && !outdated,
		"ready":                   ready,
		"outdated":                outdated,
		"runner_version":          version,
		"expected_runner_version": landlock.RunnerVersion,
		"landlock_abi":            checkRes.ABIVersion,
		"message":                 msg,
		"item":                    host,
	})
}

func (s *Server) upgradeOutdatedSSHRunners(c *gin.Context) {
	var candidates []db.SSHHost
	if err := s.gdb.Where("ready = ? AND host_key_fp != '' AND runner_version != ''", true).Find(&candidates).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询待升级 SSH 主机失败"})
		return
	}
	var hosts []db.SSHHost
	for _, h := range candidates {
		if provision.IsOutdatedSemver(h.RunnerVersion, landlock.RunnerVersion) {
			hosts = append(hosts, h)
		}
	}
	type upgradeItemResult struct {
		ID            string `json:"id"`
		Name          string `json:"name"`
		OK            bool   `json:"ok"`
		Skipped       bool   `json:"skipped,omitempty"`
		RunnerVersion string `json:"runner_version,omitempty"`
		Message       string `json:"message"`
	}
	results := make([]upgradeItemResult, 0, len(hosts))
	upgraded := 0
	skipped := 0
	failed := 0
	for i := range hosts {
		h := &hosts[i]
		res, _, wasSkipped, errMsg := s.provisionSingleSSHHostOpts(c.Request.Context(), h, "", 0, "", true)
		if wasSkipped {
			skipped++
			results = append(results, upgradeItemResult{
				ID:      h.ID,
				Name:    h.Name,
				OK:      true,
				Skipped: true,
				Message: errMsg,
			})
			continue
		}
		if errMsg != "" {
			failed++
			results = append(results, upgradeItemResult{
				ID:      h.ID,
				Name:    h.Name,
				OK:      false,
				Message: errMsg,
			})
			continue
		}
		upgraded++
		results = append(results, upgradeItemResult{
			ID:            h.ID,
			Name:          h.Name,
			OK:            true,
			RunnerVersion: res.RunnerVersion,
			Message:       res.Message,
		})
	}
	c.JSON(http.StatusOK, gin.H{
		"expected_runner_version": landlock.RunnerVersion,
		"upgraded":                upgraded,
		"skipped":                 skipped,
		"failed":                  failed,
		"results":                 results,
	})
}
