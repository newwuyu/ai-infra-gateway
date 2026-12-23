package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/executor"
	"ai-infra-gateway/internal/provision"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type mysqlInstancePayload struct {
	Name        string `json:"name" binding:"required"`
	Env         string `json:"env"`
	Host        string `json:"host" binding:"required"`
	Port        int    `json:"port"`
	AdminUser   string `json:"admin_user" binding:"required"`
	DefaultDB   string `json:"default_db" binding:"required"`
	Description string `json:"description"`
	Secret      struct {
		AdminPassword string `json:"admin_password"`
	} `json:"secret"`
}

func buildMySQLSecretMeta(sec *db.MySQLAdminSecret) string {
	meta := db.MySQLAdminSecretMeta{
		HasAdminPassword: sec.AdminPassword != "",
		UpdatedAt:        time.Now().Format(time.RFC3339),
	}
	b, _ := json.Marshal(meta)
	return string(b)
}

func (s *Server) listMySQLInstances(c *gin.Context) {
	var items []db.MySQLInstance
	if err := s.gdb.Order("created_at DESC").Find(&items).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询 MySQL 实例失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) createMySQLInstance(c *gin.Context) {
	var body mysqlInstancePayload
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请完整填写 MySQL 实例必填项（名称/地址/管理账号/默认数据库）"})
		return
	}
	env := strings.ToLower(strings.TrimSpace(body.Env))
	if env == "" {
		env = "dev"
	}
	port := body.Port
	if port <= 0 {
		port = 3306
	}
	id := uuid.NewString()
	sec := db.MySQLAdminSecret{AdminPassword: body.Secret.AdminPassword}
	b, _ := json.Marshal(sec)
	defer crypto.ZeroBytes(b)
	enc, err := s.cipher.Encrypt(b, "mysql_inst:"+id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "加密凭证失败"})
		return
	}
	inst := db.MySQLInstance{
		ID:          id,
		Name:        strings.TrimSpace(body.Name),
		Env:         env,
		Host:        strings.TrimSpace(body.Host),
		Port:        port,
		AdminUser:   strings.TrimSpace(body.AdminUser),
		DefaultDB:   strings.TrimSpace(body.DefaultDB),
		SecretEnc:   enc,
		SecretMeta:  buildMySQLSecretMeta(&sec),
		Ready:       false, // Must pass CREATE USER / GRANT admission probe.
		Description: strings.TrimSpace(body.Description),
	}
	if err := s.gdb.Create(&inst).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "创建 MySQL 实例失败（逻辑名可能已存在）"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"item": inst})
}

func (s *Server) updateMySQLInstance(c *gin.Context) {
	id := c.Param("id")
	var pre db.MySQLInstance
	if err := s.gdb.First(&pre, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "MySQL 实例不存在"})
		return
	}
	unlock := s.lockKeys("mysql:"+id, mysqlServerKey(pre.Host, pre.Port))
	defer unlock()

	var inst db.MySQLInstance
	if err := s.gdb.First(&inst, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "MySQL 实例不存在"})
		return
	}
	var body mysqlInstancePayload
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数无效"})
		return
	}

	sec, rawSec, err := executor.DecryptMySQLAdminSecret(s.cipher, &inst)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "解密现有凭证失败"})
		return
	}
	defer crypto.ZeroBytes(rawSec)

	updates := map[string]any{
		"name":           strings.TrimSpace(body.Name),
		"env":            strings.TrimSpace(body.Env),
		"host":           strings.TrimSpace(body.Host),
		"port":           body.Port,
		"admin_user":     strings.TrimSpace(body.AdminUser),
		"default_db":     strings.TrimSpace(body.DefaultDB),
		"description":    strings.TrimSpace(body.Description),
		"config_version": gorm.Expr("config_version + 1"),
	}
	targetChanged := strings.TrimSpace(body.Host) != inst.Host || body.Port != inst.Port || strings.TrimSpace(body.DefaultDB) != inst.DefaultDB
	if targetChanged || strings.TrimSpace(body.AdminUser) != inst.AdminUser || body.Secret.AdminPassword != "" {
		updates["ready"] = false
	}
	oldInst := inst
	oldAdminPass := sec.AdminPassword
	var oldPols []db.Policy
	if targetChanged {
		if err := s.gdb.Where("target_type = 'mysql' AND target_id = ?", inst.ID).Find(&oldPols).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "查询旧关联策略失败"})
			return
		}
	}
	if body.Secret.AdminPassword != "" {
		sec.AdminPassword = body.Secret.AdminPassword
		b, err := json.Marshal(sec)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "序列化凭证失败"})
			return
		}
		defer crypto.ZeroBytes(b)
		enc, err := s.cipher.Encrypt(b, "mysql_inst:"+inst.ID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "加密凭证失败"})
			return
		}
		updates["secret_enc"] = enc
		updates["secret_meta"] = buildMySQLSecretMeta(sec)
	}

	// Commit local DB changes FIRST (instance + disabling/clearing bound policies + invalidating approvals).
	// Only after the transaction succeeds do we attempt best-effort cleanup on the old remote MySQL target,
	// so a local save failure can never leave existing active grants deleted.
	if err := s.gdb.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&inst).Updates(updates).Error; err != nil {
			return err
		}
		if targetChanged {
			if err := tx.Model(&db.Policy{}).
				Where("target_type = 'mysql' AND target_id = ?", inst.ID).
				Updates(map[string]any{
					"enabled":                false,
					"provisioned_secret_enc": "",
					"provisioned_meta":       "",
				}).Error; err != nil {
				return err
			}
			if err := tx.Model(&db.ApprovalRequest{}).
				Where("target_type = ? AND target_id = ? AND status IN ?", "mysql", inst.ID, []string{"pending", "approved"}).
				Updates(map[string]any{
					"status":  "expired",
					"comment": "MySQL 实例地址或默认数据库已变更，原审批作废",
				}).Error; err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "更新 MySQL 实例失败"})
		return
	}

	var oldOrphans, oldErrs []string
	persistedAll := true
	if targetChanged && len(oldPols) > 0 {
		oldOrphans, oldErrs, persistedAll = s.dropMySQLPoliciesWithRecord(c.Request.Context(), &oldInst, oldAdminPass, oldPols)
	}
	_ = s.gdb.First(&inst, "id = ?", id).Error
	resp := gin.H{"item": inst}
	if len(oldErrs) > 0 {
		resp["cleanup_warnings"] = oldErrs
		resp["orphan_users"] = oldOrphans
		if !persistedAll {
			resp["cleanup_persist_failed"] = true
		}
	}
	c.JSON(http.StatusOK, resp)
}

func (s *Server) deleteMySQLInstance(c *gin.Context) {
	id := c.Param("id")
	var pre db.MySQLInstance
	if err := s.gdb.First(&pre, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "MySQL 实例不存在"})
		return
	}
	unlock := s.lockKeys("mysql:"+id, mysqlServerKey(pre.Host, pre.Port))
	defer unlock()

	var pols []db.Policy
	if err := s.gdb.Where("target_type = 'mysql' AND target_id = ?", id).Find(&pols).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询关联策略失败"})
		return
	}
	forcedSkip := false
	persistedAll := true
	var orphanUsers []string
	var dropped []droppedMySQLPolicy
	if len(pols) > 0 {
		force := c.Query("force") == "true"
		orphans, errMsgs, okPersist, d := s.cleanupMySQLPolicies(c.Request.Context(), pols, force)
		orphanUsers = orphans
		persistedAll = okPersist
		dropped = d
		if len(errMsgs) > 0 {
			if !force {
				c.JSON(http.StatusConflict, gin.H{
					"error":          "清理 MySQL 专属账号失败，已阻止删除实例：" + strings.Join(errMsgs, "；"),
					"force_required": true,
					"orphan_users":   orphans,
				})
				return
			}
			forcedSkip = true
		}
	}
	tx := s.gdb.Begin()
	if err := tx.Where("target_type = 'mysql' AND target_id = ?", id).Delete(&db.Policy{}).Error; err != nil {
		tx.Rollback()
		msg := "解绑关联策略失败"
		resp := gin.H{}
		if note, rFail, allDisabled := s.compensateDroppedMySQLPolicies(dropped, "delete_mysql_instance_local_failed"); note != "" {
			msg += "（" + note + "）"
			if rFail {
				resp["restore_failed"] = true
				resp["policy_disabled"] = allDisabled
			}
		}
		resp["error"] = msg
		c.JSON(http.StatusInternalServerError, resp)
		return
	}
	if err := tx.Delete(&db.MySQLInstance{}, "id = ?", id).Error; err != nil {
		tx.Rollback()
		msg := "删除 MySQL 实例失败"
		resp := gin.H{}
		if note, rFail, allDisabled := s.compensateDroppedMySQLPolicies(dropped, "delete_mysql_instance_local_failed"); note != "" {
			msg += "（" + note + "）"
			if rFail {
				resp["restore_failed"] = true
				resp["policy_disabled"] = allDisabled
			}
		}
		resp["error"] = msg
		c.JSON(http.StatusInternalServerError, resp)
		return
	}
	if err := tx.Commit().Error; err != nil {
		msg := "提交删除事务失败"
		resp := gin.H{}
		if note, rFail, allDisabled := s.compensateDroppedMySQLPolicies(dropped, "delete_mysql_instance_local_failed"); note != "" {
			msg += "（" + note + "）"
			if rFail {
				resp["restore_failed"] = true
				resp["policy_disabled"] = allDisabled
			}
		}
		resp["error"] = msg
		c.JSON(http.StatusInternalServerError, resp)
		return
	}
	msg := "已删除"
	resp := gin.H{}
	if forcedSkip {
		if persistedAll {
			msg = "已强制删除本地实例记录（远端 MySQL 账号清理失败，已加入待清理队列）"
		} else {
			msg = fmt.Sprintf("已强制删除本地实例记录，但远端清理失败且写入待清理队列失败，请立即手工删除账号: %s", strings.Join(orphanUsers, ", "))
			resp["cleanup_persist_failed"] = true
			resp["orphan_users"] = orphanUsers
		}
	}
	resp["message"] = msg
	c.JSON(http.StatusOK, resp)
}

func (s *Server) provisionMySQLInstance(c *gin.Context) {
	id := c.Param("id")
	var inst db.MySQLInstance
	if err := s.gdb.First(&inst, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "MySQL 实例不存在"})
		return
	}
	origVersion := inst.ConfigVersion
	sec, rawSec, err := executor.DecryptMySQLAdminSecret(s.cipher, &inst)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "解密凭证失败"})
		return
	}
	defer crypto.ZeroBytes(rawSec)

	now := time.Now()
	res, err := provision.ProvisionMySQLInstance(c.Request.Context(), &inst, sec.AdminPassword)
	if err != nil {
		tx := s.gdb.Model(&db.MySQLInstance{}).
			Where("id = ? AND config_version = ?", inst.ID, origVersion).
			Updates(map[string]any{
				"ready":             false,
				"last_check_status": "error",
				"last_check_msg":    err.Error(),
				"last_check_at":     &now,
			})
		if tx.Error != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "检测失败且写回状态出错"})
			return
		}
		if tx.RowsAffected == 0 {
			c.JSON(http.StatusConflict, gin.H{"ready": false, "stale": true, "message": "检测期间实例配置已变更，已丢弃过期检测结果，请重新检测"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"ready": false, "message": err.Error()})
		return
	}

	tx := s.gdb.Model(&db.MySQLInstance{}).
		Where("id = ? AND config_version = ?", inst.ID, origVersion).
		Updates(map[string]any{
			"ready":             true,
			"server_version":    res.ServerVersion,
			"last_check_status": "ok",
			"last_check_msg":    res.Message,
			"last_check_at":     &now,
		})
	if tx.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "检测成功，但保存状态到数据库失败"})
		return
	}
	if tx.RowsAffected == 0 {
		c.JSON(http.StatusConflict, gin.H{"ready": false, "stale": true, "message": "检测期间实例配置已变更，已丢弃过期检测结果，请重新检测"})
		return
	}
	_ = s.gdb.First(&inst, "id = ?", id).Error
	c.JSON(http.StatusOK, gin.H{
		"ready":          true,
		"server_version": res.ServerVersion,
		"latency_ms":     res.LatencyMs,
		"message":        res.Message,
		"item":           inst,
	})
}
