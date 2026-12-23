package api

import (
	"net/http"
	"strings"
	"time"

	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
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
	// Agent locks precede target locks in lockKeys. Keep the target locks through
	// rollback so an instance deletion cannot commit between drop and restore.
	if len(pols) > 0 {
		keys := make([]string, 0, len(pols))
		for _, p := range pols {
			keys = append(keys, "mysql:"+p.TargetID)
		}
		release := s.lockKeys(keys...)
		defer release()
		if err := s.gdb.Where("agent_id = ? AND target_type = 'mysql'", id).Find(&pols).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "重新核对 Agent 关联策略失败"})
			return
		}
	}
	s.deleteWithPolicies(c, pols, "删除 Agent", "delete_agent_local_failed", func(tx *gorm.DB) error {
		if err := tx.Where("agent_id = ?", id).Delete(&db.Policy{}).Error; err != nil {
			return err
		}
		return tx.Delete(&db.Agent{}, "id = ?", id).Error
	})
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
