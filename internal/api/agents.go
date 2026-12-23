package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func (s *Server) listAgents(c *gin.Context) {
	var items []db.Agent
	if err := s.gdb.Order("created_at DESC").Find(&items).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询 Agent 失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) createAgent(c *gin.Context) {
	var body struct {
		Name                 string `json:"name" binding:"required"`
		Description          string `json:"description"`
		RateLimitRPM         int    `json:"rate_limit_rpm"`
		MaxConsecutiveDenies *int   `json:"max_consecutive_denies"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请输入 Agent 名称"})
		return
	}
	rpm := body.RateLimitRPM
	if rpm <= 0 {
		rpm = 60
	}
	maxDenies := 10
	if body.MaxConsecutiveDenies != nil {
		if *body.MaxConsecutiveDenies < 0 {
			maxDenies = 10
		} else {
			maxDenies = *body.MaxConsecutiveDenies
		}
	}

	plainToken, tokenHash, prefix, err := crypto.GenerateAgentToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "生成 Token 失败"})
		return
	}
	id := uuid.NewString()
	now := time.Now()
	// Insert via map so explicit max_consecutive_denies=0 is never replaced by GORM default:10.
	if err := s.gdb.Model(&db.Agent{}).Create(map[string]any{
		"id":                     id,
		"name":                   strings.TrimSpace(body.Name),
		"description":            strings.TrimSpace(body.Description),
		"token_hash":             tokenHash,
		"token_prefix":           prefix,
		"enabled":                true,
		"rate_limit_rpm":         rpm,
		"max_consecutive_denies": maxDenies,
		"consecutive_denies":     0,
		"created_at":             now,
		"updated_at":             now,
	}).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "创建 Agent 失败（名称可能已存在）"})
		return
	}
	var agent db.Agent
	_ = s.gdb.First(&agent, "id = ?", id).Error
	c.JSON(http.StatusCreated, gin.H{
		"item":  agent,
		"token": plainToken, // Shown once only!
	})
}

func (s *Server) updateAgent(c *gin.Context) {
	id := c.Param("id")
	var body struct {
		Name                 string `json:"name" binding:"required"`
		Description          string `json:"description"`
		RateLimitRPM         int    `json:"rate_limit_rpm"`
		MaxConsecutiveDenies int    `json:"max_consecutive_denies"`
		Enabled              *bool  `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数无效"})
		return
	}
	updates := map[string]any{
		"name":                   strings.TrimSpace(body.Name),
		"description":            strings.TrimSpace(body.Description),
		"rate_limit_rpm":         body.RateLimitRPM,
		"max_consecutive_denies": body.MaxConsecutiveDenies,
	}
	if body.Enabled != nil {
		updates["enabled"] = *body.Enabled
		if *body.Enabled {
			updates["consecutive_denies"] = 0
		}
	}
	if err := s.gdb.Model(&db.Agent{}).Where("id = ?", id).Updates(updates).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "更新 Agent 失败"})
		return
	}
	var agent db.Agent
	_ = s.gdb.First(&agent, "id = ?", id).Error
	c.JSON(http.StatusOK, gin.H{"item": agent})
}

func (s *Server) deleteAgent(c *gin.Context) {
	id := c.Param("id")
	unlock := s.lockAgent(id)
	defer unlock()

	var pols []db.Policy
	if err := s.gdb.Where("agent_id = ? AND target_type = 'mysql'", id).Find(&pols).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询 Agent 关联策略失败"})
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
					"error":          "清理 Agent 关联的 MySQL 专属账号失败，已阻止删除：" + strings.Join(errMsgs, "；"),
					"force_required": true,
					"orphan_users":   orphans,
				})
				return
			}
			forcedSkip = true
		}
	}
	tx := s.gdb.Begin()
	if err := tx.Where("agent_id = ?", id).Delete(&db.Policy{}).Error; err != nil {
		tx.Rollback()
		msg := "删除 Agent 关联策略失败"
		resp := gin.H{}
		if note, rFail, allDisabled := s.compensateDroppedMySQLPolicies(dropped, "delete_agent_local_failed"); note != "" {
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
	if err := tx.Delete(&db.Agent{}, "id = ?", id).Error; err != nil {
		tx.Rollback()
		msg := "删除 Agent 失败"
		resp := gin.H{}
		if note, rFail, allDisabled := s.compensateDroppedMySQLPolicies(dropped, "delete_agent_local_failed"); note != "" {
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
		if note, rFail, allDisabled := s.compensateDroppedMySQLPolicies(dropped, "delete_agent_local_failed"); note != "" {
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
			msg = "已强制删除本地 Agent 记录（远端 MySQL 账号清理失败，已加入待清理队列）"
		} else {
			msg = fmt.Sprintf("已强制删除本地 Agent 记录，但远端清理失败且写入待清理队列失败，请立即手工删除账号: %s", strings.Join(orphanUsers, ", "))
			resp["cleanup_persist_failed"] = true
			resp["orphan_users"] = orphanUsers
		}
	}
	resp["message"] = msg
	c.JSON(http.StatusOK, resp)
}

func (s *Server) rotateAgentToken(c *gin.Context) {
	id := c.Param("id")
	var agent db.Agent
	if err := s.gdb.First(&agent, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Agent 不存在"})
		return
	}
	plainToken, tokenHash, prefix, err := crypto.GenerateAgentToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "生成新 Token 失败"})
		return
	}
	if err := s.gdb.Model(&agent).Updates(map[string]any{
		"token_hash":   tokenHash,
		"token_prefix": prefix,
	}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "轮换 Token 失败"})
		return
	}
	agent.TokenPrefix = prefix
	c.JSON(http.StatusOK, gin.H{
		"item":  agent,
		"token": plainToken,
	})
}

func (s *Server) toggleAgent(c *gin.Context) {
	id := c.Param("id")
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数无效"})
		return
	}
	updates := map[string]any{"enabled": body.Enabled}
	if body.Enabled {
		updates["consecutive_denies"] = 0
	}
	if err := s.gdb.Model(&db.Agent{}).Where("id = ?", id).Updates(updates).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "切换状态失败"})
		return
	}
	var agent db.Agent
	_ = s.gdb.First(&agent, "id = ?", id).Error
	c.JSON(http.StatusOK, gin.H{"item": agent})
}
