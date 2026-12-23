package api

import (
	"net/http"
	"strings"
	"time"

	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/landlock"
	"ai-infra-gateway/internal/provision"

	"github.com/gin-gonic/gin"
)

func (s *Server) adminAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		h := strings.TrimSpace(c.GetHeader("Authorization"))
		if !strings.HasPrefix(strings.ToLower(h), "bearer ") {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "未登录或 Token 缺失"})
			return
		}
		tok := strings.TrimSpace(h[7:])
		claims, err := crypto.VerifyAdminJWT(s.jwtSecret, tok)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "登录已过期，请重新登录"})
			return
		}
		var user db.AdminUser
		if err := s.gdb.Select("id", "username", "role", "token_version").First(&user, "id = ?", claims.UserID).Error; err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "会话已失效，请重新登录"})
			return
		}
		if claims.TokenVersion != user.TokenVersion {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "密码已修改，旧会话已失效，请重新登录"})
			return
		}
		c.Set("admin_user_id", user.ID)
		c.Set("admin_username", user.Username)
		c.Set("admin_role", user.Role)
		c.Next()
	}
}

const (
	maxLoginFailures = 5
	loginFailWindow  = 5 * time.Minute
)

func (s *Server) isLoginBlocked(ip string) bool {
	cutoff := time.Now().Add(-loginFailWindow)
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	ts := s.loginFails[ip]
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	s.loginFails[ip] = kept
	return len(kept) >= maxLoginFailures
}

func (s *Server) recordLoginFailure(ip string) {
	now := time.Now()
	cutoff := now.Add(-loginFailWindow)
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	ts := s.loginFails[ip]
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	s.loginFails[ip] = append(kept, now)
}

func (s *Server) clearLoginFailures(ip string) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	delete(s.loginFails, ip)
}

func (s *Server) adminLogin(c *gin.Context) {
	ip := c.ClientIP()
	if s.isLoginBlocked(ip) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "登录失败次数过多，请 5 分钟后再试"})
		return
	}
	var body struct {
		Username string `json:"username" binding:"required"`
		Password string `json:"password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请输入用户名和密码"})
		return
	}
	var user db.AdminUser
	if err := s.gdb.First(&user, "username = ?", strings.TrimSpace(body.Username)).Error; err != nil {
		s.recordLoginFailure(ip)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "用户名或密码错误"})
		return
	}
	if !crypto.VerifyPassword(user.PasswordHash, body.Password) {
		s.recordLoginFailure(ip)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "用户名或密码错误"})
		return
	}
	s.clearLoginFailures(ip)
	ver := user.TokenVersion
	if ver <= 0 {
		ver = 1
	}
	tok, err := crypto.SignAdminJWT(s.jwtSecret, user.ID, user.Username, user.Role, ver, s.jwtTTL)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "签发会话失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"token": tok,
		"user": gin.H{
			"id":       user.ID,
			"username": user.Username,
			"role":     user.Role,
		},
	})
}

func (s *Server) adminMe(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"id":       c.GetString("admin_user_id"),
		"username": c.GetString("admin_username"),
		"role":     c.GetString("admin_role"),
	})
}

func (s *Server) adminChangePassword(c *gin.Context) {
	var body struct {
		OldPassword string `json:"old_password" binding:"required"`
		NewPassword string `json:"new_password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请填写原密码和新密码"})
		return
	}
	if len(body.NewPassword) < 8 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "新密码长度至少 8 位"})
		return
	}
	uid := c.GetString("admin_user_id")
	var user db.AdminUser
	if err := s.gdb.First(&user, "id = ?", uid).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在"})
		return
	}
	if !crypto.VerifyPassword(user.PasswordHash, body.OldPassword) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "原密码不正确"})
		return
	}
	hash, err := crypto.HashPassword(body.NewPassword)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "加密密码失败"})
		return
	}
	nextVer := user.TokenVersion + 1
	if nextVer <= 1 {
		nextVer = 2
	}
	if err := s.gdb.Model(&user).Updates(map[string]any{
		"password_hash": hash,
		"token_version": nextVer,
	}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新密码失败"})
		return
	}
	newTok, _ := crypto.SignAdminJWT(s.jwtSecret, user.ID, user.Username, user.Role, nextVer, s.jwtTTL)
	c.JSON(http.StatusOK, gin.H{
		"message": "密码已更新，所有旧会话已失效",
		"token":   newTok,
	})
}

func (s *Server) adminDashboard(c *gin.Context) {
	var sshCount, sshReady, sshOutdated, mysqlCount, mysqlReady, agentCount, enabledAgentCount, pendingApprovals, todayDenied, todayTotal int64
	now := time.Now()
	startOfDay := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())

	s.gdb.Model(&db.SSHHost{}).Count(&sshCount)
	var readySSH []db.SSHHost
	s.gdb.Select("id", "runner_version", "host_key_fp").Where("ready = ?", true).Find(&readySSH)
	for _, h := range readySSH {
		if s.gw.Held("ssh:" + h.ID) {
			continue
		}
		sshReady++
		if h.HostKeyFP != "" && provision.IsOutdatedSemver(h.RunnerVersion, landlock.RunnerVersion) {
			sshOutdated++
		}
	}
	s.gdb.Model(&db.MySQLInstance{}).Count(&mysqlCount)
	s.gdb.Model(&db.MySQLInstance{}).Where("ready = ?", true).Count(&mysqlReady)
	s.gdb.Model(&db.Agent{}).Count(&agentCount)
	s.gdb.Model(&db.Agent{}).Where("enabled = ?", true).Count(&enabledAgentCount)
	s.gdb.Model(&db.ApprovalRequest{}).Where("status = ? AND expires_at > ?", "pending", now).Count(&pendingApprovals)
	s.gdb.Model(&db.AuditLog{}).Where("created_at >= ?", startOfDay).Count(&todayTotal)
	s.gdb.Model(&db.AuditLog{}).Where("created_at >= ? AND decision = ?", startOfDay, "deny").Count(&todayDenied)

	c.JSON(http.StatusOK, gin.H{
		"ssh_host_count":          sshCount,
		"ssh_ready_count":         sshReady,
		"ssh_outdated_runners":    sshOutdated,
		"expected_runner_version": landlock.RunnerVersion,
		"mysql_instance_count":    mysqlCount,
		"mysql_ready_count":       mysqlReady,
		"agent_count":             agentCount,
		"enabled_agent_count":     enabledAgentCount,
		"pending_approvals":       pendingApprovals,
		"today_total":             todayTotal,
		"today_denied":            todayDenied,
	})
}
