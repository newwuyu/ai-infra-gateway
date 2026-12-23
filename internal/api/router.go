package api

import (
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	webui "ai-infra-gateway"
	"ai-infra-gateway/internal/approval"
	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/landlock"
	"ai-infra-gateway/internal/mcp"
	"ai-infra-gateway/internal/policy"
	"ai-infra-gateway/internal/provision"
	"ai-infra-gateway/internal/service"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type Server struct {
	gdb              *gorm.DB
	cipher           *crypto.Cipher
	jwtSecret        []byte
	approval         *approval.Service
	gw               *service.Gateway
	mcpSrv           *mcp.Server
	webFS            fs.FS
	runnerFetcher    func(arch string) ([]byte, error)
	sshProvisioner   func(context.Context, *db.SSHHost, *db.SSHHostSecret, func(string) ([]byte, error)) (*provision.SSHProvisionResult, error)
	sshRunnerChecker func(context.Context, *db.SSHHost, *db.SSHHostSecret) (*landlock.CheckResult, error)
	mysqlDatabases   func(context.Context, *db.MySQLInstance, string) ([]string, error)
	mysqlSyncer      func(context.Context, *db.MySQLInstance, string, string, policy.MySQLRules, *db.MySQLProvisionedSecret) (*db.MySQLProvisionedSecret, error)
	mysqlDropper     func(context.Context, *db.MySQLInstance, string, string) error
	mysqlUserDropper func(context.Context, *db.MySQLInstance, string, []string) error
	trustedProxies   []string
	jwtTTL           time.Duration

	loginMu    sync.Mutex
	loginFails map[string][]time.Time
	resLocksMu sync.Mutex
	resLocks   map[string]*sync.Mutex
}

func NewServer(gdb *gorm.DB, cipher *crypto.Cipher, jwtSecret []byte, appSvc *approval.Service, gw *service.Gateway, webFS fs.FS) *Server {
	return &Server{
		gdb:              gdb,
		cipher:           cipher,
		jwtSecret:        jwtSecret,
		approval:         appSvc,
		gw:               gw,
		mcpSrv:           mcp.NewServer(gw),
		webFS:            webFS,
		runnerFetcher:    webui.RunnerBinary,
		sshProvisioner:   provision.ProvisionSSHHost,
		sshRunnerChecker: provision.CheckSSHHostRunner,
		mysqlDatabases:   provision.ListMySQLDatabases,
		mysqlSyncer:      provision.SyncMySQLPolicyUsers,
		mysqlUserDropper: provision.DropMySQLUsers,
		trustedProxies:   []string{"127.0.0.1", "::1"},
		jwtTTL:           8 * time.Hour,
		loginFails:       make(map[string][]time.Time),
		resLocks:         make(map[string]*sync.Mutex),
	}
}

// lockKey serializes concurrent operations touching the same logical resource.
func (s *Server) lockKey(key string) func() {
	s.resLocksMu.Lock()
	mu, ok := s.resLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		s.resLocks[key] = mu
	}
	s.resLocksMu.Unlock()
	mu.Lock()
	return mu.Unlock
}

// lockKeys acquires multiple resource locks in lexicographical order to prevent deadlocks.
func (s *Server) lockKeys(keys ...string) func() {
	uniq := make(map[string]struct{}, len(keys))
	sorted := make([]string, 0, len(keys))
	for _, k := range keys {
		if k == "" {
			continue
		}
		if _, exists := uniq[k]; !exists {
			uniq[k] = struct{}{}
			sorted = append(sorted, k)
		}
	}
	sort.Strings(sorted)
	unlocks := make([]func(), 0, len(sorted))
	for _, k := range sorted {
		unlocks = append(unlocks, s.lockKey(k))
	}
	return func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}
}

// lockSSHHost serializes provisioning/upgrade/edit/delete operations targeting the same SSH host ID.
func (s *Server) lockSSHHost(hostID string) func() {
	return s.lockKey("ssh:" + hostID)
}

// Runner paths use POSIX semantics even when the gateway runs on Windows.
func normalizeRunnerPath(raw string) string {
	p := strings.TrimSpace(raw)
	if path.IsAbs(p) {
		return path.Clean(p)
	}
	return p
}

func sshResourceKeys(host *db.SSHHost) []string {
	keys := []string{"ssh:" + host.ID}
	if h := strings.ToLower(strings.TrimSpace(host.Host)); h != "" && host.Port > 0 {
		if eu := strings.TrimSpace(host.ExecUser); eu != "" {
			keys = append(keys, fmt.Sprintf("ssh_ep:%s:%d:%s", h, host.Port, eu))
		}
		if rp := normalizeRunnerPath(host.RunnerPath); rp != "" {
			keys = append(keys, fmt.Sprintf("ssh_runner:%s:%d:%s", h, host.Port, rp))
		}
	}
	return keys
}

func mysqlServerKey(host string, port int) string {
	return fmt.Sprintf("mysql_srv:%s:%d", strings.ToLower(strings.TrimSpace(host)), port)
}

// lockMySQLInstance serializes edit/delete/policy operations targeting the same MySQL instance ID.
func (s *Server) lockMySQLInstance(instID string) func() {
	return s.lockKey("mysql:" + instID)
}

// lockAgent serializes delete/policy operations targeting the same Agent ID.
func (s *Server) lockAgent(agentID string) func() {
	return s.lockKey("agent:" + agentID)
}

func (s *Server) SetAuthOptions(trustedProxies []string, jwtTTL time.Duration) {
	if trustedProxies != nil {
		s.trustedProxies = trustedProxies
	}
	if jwtTTL > 0 {
		s.jwtTTL = jwtTTL
	}
}

func (s *Server) Router() *gin.Engine {
	r := gin.New()
	r.Use(gin.Recovery())
	_ = r.SetTrustedProxies(s.trustedProxies)

	r.GET("/healthz", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	// MCP Streamable HTTP endpoint for AI Agents
	r.POST("/mcp", s.mcpSrv.Handle)
	r.GET("/mcp", func(c *gin.Context) {
		c.Header("Allow", "POST")
		c.JSON(http.StatusMethodNotAllowed, gin.H{"error": "GET SSE stream is not supported; use POST /mcp"})
	})

	// Agent REST API (equivalent to MCP tools)
	agentGroup := r.Group("/api/v1/agent", s.agentAuthMiddleware())
	{
		agentGroup.GET("/instances", s.agentListInstances)
		agentGroup.POST("/mysql/schema", s.agentMySQLSchema)
		agentGroup.POST("/mysql/query", s.agentMySQLQuery)
		agentGroup.POST("/ssh/templates", s.agentSSHListTemplates)
		agentGroup.POST("/ssh/exec", s.agentSSHExec)
		agentGroup.GET("/approvals/:id", s.agentCheckApproval)
	}

	// Admin Console API
	admin := r.Group("/api/v1/admin")
	{
		admin.POST("/auth/login", s.adminLogin)

		authed := admin.Group("", s.adminAuthMiddleware())
		{
			authed.GET("/auth/me", s.adminMe)
			authed.POST("/auth/change-password", s.adminChangePassword)
			authed.GET("/dashboard", s.adminDashboard)

			// Dedicated SSH Hosts (mandatory Landlock gw-runner admission)
			authed.GET("/ssh-hosts", s.listSSHHosts)
			authed.POST("/ssh-hosts", s.createSSHHost)
			authed.POST("/ssh-hosts/upgrade-outdated", s.upgradeOutdatedSSHRunners)
			authed.PUT("/ssh-hosts/:id", s.updateSSHHost)
			authed.DELETE("/ssh-hosts/:id", s.deleteSSHHost)
			authed.POST("/ssh-hosts/:id/probe", s.probeSSHHost)
			authed.POST("/ssh-hosts/:id/trust-fingerprint", s.trustAndProvisionSSHHost)
			authed.POST("/ssh-hosts/:id/provision", s.provisionSSHHost)
			authed.POST("/ssh-hosts/:id/check-runner", s.checkSSHHostRunner)

			// Dedicated MySQL Instances (mandatory GRANT capability admission)
			authed.GET("/mysql-instances", s.listMySQLInstances)
			authed.GET("/mysql-instances/:id/databases", s.listInstanceDatabases)
			authed.POST("/mysql-instances", s.createMySQLInstance)
			authed.PUT("/mysql-instances/:id", s.updateMySQLInstance)
			authed.DELETE("/mysql-instances/:id", s.deleteMySQLInstance)
			authed.POST("/mysql-instances/:id/provision", s.provisionMySQLInstance)

			// Persisted pending remote MySQL account cleanups
			authed.GET("/mysql-cleanups", s.listPendingMySQLCleanups)
			authed.POST("/mysql-cleanups/:id/retry", s.retryPendingMySQLCleanup)
			authed.DELETE("/mysql-cleanups/:id", s.dismissPendingMySQLCleanup)

			// Agents
			authed.GET("/agents", s.listAgents)
			authed.POST("/agents", s.createAgent)
			authed.PUT("/agents/:id", s.updateAgent)
			authed.DELETE("/agents/:id", s.deleteAgent)
			authed.POST("/agents/:id/rotate-token", s.rotateAgentToken)
			authed.PATCH("/agents/:id/toggle", s.toggleAgent)

			// Policies & Dry-Run
			authed.GET("/policies", s.listPolicies)
			authed.GET("/policies/presets", s.listPolicyPresets)
			authed.POST("/policies", s.upsertPolicy)
			authed.PUT("/policies/:id", s.updatePolicy)
			authed.DELETE("/policies/:id", s.deletePolicy)
			authed.POST("/policies/dry-run", s.dryRunPolicy)

			// Approvals
			authed.GET("/approvals", s.listApprovals)
			authed.POST("/approvals/:id/approve", s.approveRequest)
			authed.POST("/approvals/:id/reject", s.rejectRequest)

			// Audit logs
			authed.GET("/audit-logs", s.listAuditLogs)
			authed.GET("/audit-logs/:id", s.getAuditLog)

			// Settings
			authed.GET("/settings/webhook", s.getWebhookSettings)
			authed.PUT("/settings/webhook", s.updateWebhookSettings)
			authed.POST("/settings/webhook/test", s.testWebhookSettings)
		}
	}

	r.NoRoute(s.serveSPA)
	return r
}

func (s *Server) serveSPA(c *gin.Context) {
	p := c.Request.URL.Path
	if strings.HasPrefix(p, "/api/") || p == "/mcp" {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	if s.webFS == nil {
		c.String(http.StatusOK, "AI Infra Gateway is running. Frontend assets not embedded.")
		return
	}
	clean := strings.TrimPrefix(p, "/")
	if clean != "" {
		if f, err := s.webFS.Open(clean); err == nil {
			stat, _ := f.Stat()
			_ = f.Close()
			if stat != nil && !stat.IsDir() {
				http.FileServer(http.FS(s.webFS)).ServeHTTP(c.Writer, c.Request)
				return
			}
		}
	}
	indexBytes, err := fs.ReadFile(s.webFS, "index.html")
	if err != nil {
		c.String(http.StatusOK, "AI Infra Gateway is running.")
		return
	}
	c.Data(http.StatusOK, "text/html; charset=utf-8", indexBytes)
}
