package api

import (
	"net/http"
	"strconv"
	"strings"

	"ai-infra-gateway/internal/db"

	"github.com/gin-gonic/gin"
)

func (s *Server) listAuditLogs(c *gin.Context) {
	limit := 100
	if l := c.Query("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	q := s.gdb.Order("created_at DESC").Limit(limit)
	if v := strings.TrimSpace(c.Query("agent_id")); v != "" {
		q = q.Where("agent_id = ?", v)
	}
	if v := strings.TrimSpace(c.Query("target_id")); v != "" {
		q = q.Where("target_id = ?", v)
	}
	if v := strings.TrimSpace(c.Query("decision")); v != "" && v != "all" {
		q = q.Where("decision = ?", v)
	}
	if v := strings.TrimSpace(c.Query("exec_status")); v != "" && v != "all" {
		q = q.Where("exec_status = ?", v)
	}
	if v := strings.TrimSpace(c.Query("keyword")); v != "" {
		like := "%" + v + "%"
		q = q.Where("raw_input LIKE ? OR rewritten_input LIKE ? OR rule_hit LIKE ? OR result_summary LIKE ?", like, like, like, like)
	}

	var items []db.AuditLog
	if err := q.Find(&items).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询审计日志失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) getAuditLog(c *gin.Context) {
	id := c.Param("id")
	var item db.AuditLog
	if err := s.gdb.First(&item, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "日志记录不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"item": item})
}
