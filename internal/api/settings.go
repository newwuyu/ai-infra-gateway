package api

import (
	"net/http"

	"ai-infra-gateway/internal/approval"

	"github.com/gin-gonic/gin"
)

func (s *Server) getWebhookSettings(c *gin.Context) {
	cfg, err := s.approval.GetWebhookConfig()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取 Webhook 配置失败"})
		return
	}
	hasSecret := cfg.Secret != ""
	safe := *cfg
	safe.Secret = ""
	c.JSON(http.StatusOK, gin.H{
		"config":     safe,
		"has_secret": hasSecret,
	})
}

func (s *Server) updateWebhookSettings(c *gin.Context) {
	var body approval.WebhookConfig
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数无效"})
		return
	}
	existing, _ := s.approval.GetWebhookConfig()
	if body.Secret == "" && existing != nil {
		body.Secret = existing.Secret
	}
	if err := s.approval.SaveWebhookConfig(&body); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存 Webhook 配置失败"})
		return
	}
	safe := body
	hasSecret := safe.Secret != ""
	safe.Secret = ""
	c.JSON(http.StatusOK, gin.H{
		"message":    "已保存",
		"config":     safe,
		"has_secret": hasSecret,
	})
}

func (s *Server) testWebhookSettings(c *gin.Context) {
	var body approval.WebhookConfig
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数无效"})
		return
	}
	existing, _ := s.approval.GetWebhookConfig()
	if body.Secret == "" && existing != nil {
		body.Secret = existing.Secret
	}
	if _, err := approval.ValidateAndResolveWebhookURL(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.approval.SendTestWebhook(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "测试推送失败: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "测试通知已发送"})
}
