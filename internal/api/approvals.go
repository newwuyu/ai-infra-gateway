package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"ai-infra-gateway/internal/db"

	"github.com/gin-gonic/gin"
)

func (s *Server) listApprovals(c *gin.Context) {
	status := strings.TrimSpace(c.Query("status"))
	limit := 50
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			if n < 1 {
				n = 1
			} else if n > 200 {
				n = 200
			}
			limit = n
		}
	}
	offset := 0
	if raw := strings.TrimSpace(c.Query("offset")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			offset = n
		}
	}
	now := time.Now()
	// Atomically expire stale pending/approved tickets BEFORE filtering so concurrent
	// approvals cannot be overwritten and `?status=pending` never returns expired rows.
	if err := s.gdb.Model(&db.ApprovalRequest{}).
		Where("status IN ? AND expires_at <= ?", []string{"pending", "approved"}, now).
		Update("status", "expired").Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新过期审批状态失败"})
		return
	}
	q := s.gdb.Model(&db.ApprovalRequest{})
	if status != "" && status != "all" {
		q = q.Where("status = ?", status)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "统计审批记录失败"})
		return
	}
	var items []db.ApprovalRequest
	if err := q.Order("created_at DESC").Limit(limit).Offset(offset).Find(&items).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询审批列表失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"items":  items,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	})
}

func (s *Server) approveRequest(c *gin.Context) {
	id := c.Param("id")
	var body struct {
		Comment string `json:"comment"`
	}
	_ = c.ShouldBindJSON(&body)
	approver := c.GetString("admin_username")
	req, err := s.approval.Approve(id, approver, body.Comment)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"item": req})
}

func (s *Server) rejectRequest(c *gin.Context) {
	id := c.Param("id")
	var body struct {
		Comment string `json:"comment"`
	}
	_ = c.ShouldBindJSON(&body)
	approver := c.GetString("admin_username")
	req, err := s.approval.Reject(id, approver, body.Comment)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"item": req})
}
