package api

import (
	"errors"
	"net/http"
	"strings"

	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/service"

	"github.com/gin-gonic/gin"
)

func (s *Server) agentAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		tok := ""
		h := strings.TrimSpace(c.GetHeader("Authorization"))
		if strings.HasPrefix(strings.ToLower(h), "bearer ") {
			tok = strings.TrimSpace(h[7:])
		} else {
			tok = strings.TrimSpace(c.GetHeader("X-Agent-Token"))
		}
		agent, err := s.gw.AuthenticateAgent(tok)
		if err != nil {
			status := http.StatusUnauthorized
			if errors.Is(err, service.ErrRateLimited) {
				status = http.StatusTooManyRequests
			}
			c.AbortWithStatusJSON(status, gin.H{"error": err.Error()})
			return
		}
		c.Set("agent", agent)
		c.Next()
	}
}

func currentAgent(c *gin.Context) *db.Agent {
	v, _ := c.Get("agent")
	a, _ := v.(*db.Agent)
	return a
}

func (s *Server) agentListInstances(c *gin.Context) {
	items, err := s.gw.ListInstances(currentAgent(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"instances": items})
}

func (s *Server) agentMySQLSchema(c *gin.Context) {
	var body struct {
		Instance string `json:"instance" binding:"required"`
		Table    string `json:"table"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	resp, err := s.gw.MySQLSchema(c.Request.Context(), currentAgent(c), body.Instance, body.Table)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (s *Server) agentMySQLQuery(c *gin.Context) {
	var body service.MySQLQueryInput
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	resp, err := s.gw.MySQLQuery(c.Request.Context(), currentAgent(c), body)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (s *Server) agentSSHListTemplates(c *gin.Context) {
	var body struct {
		Instance string `json:"instance" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	resp, err := s.gw.SSHListTemplates(currentAgent(c), body.Instance)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (s *Server) agentSSHExec(c *gin.Context) {
	var body service.SSHExecInput
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	resp, err := s.gw.SSHExec(c.Request.Context(), currentAgent(c), body)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (s *Server) agentCheckApproval(c *gin.Context) {
	resp, err := s.gw.CheckApproval(currentAgent(c), c.Param("id"))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, resp)
}
