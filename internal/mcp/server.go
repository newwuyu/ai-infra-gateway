package mcp

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/service"

	"github.com/gin-gonic/gin"
)

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type jsonRPCResponse struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      any           `json:"id,omitempty"`
	Result  any           `json:"result,omitempty"`
	Error   *jsonRPCError `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type Server struct {
	gw *service.Gateway
}

func NewServer(gw *service.Gateway) *Server {
	return &Server{gw: gw}
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "list_instances",
			"description": "列出当前 AI Agent 有权访问的 SSH 主机和 MySQL 实例（仅返回逻辑名称与环境，不含 IP 或密码）。",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			"name":        "mysql_schema",
			"description": "查询指定 MySQL 实例中允许访问的表与列结构（自动过滤禁查表）。",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"instance": map[string]any{"type": "string", "description": "MySQL 实例逻辑名"},
					"table":    map[string]any{"type": "string", "description": "可选，支持表名或库名.表名，留空列出首个授权库的表"},
				},
				"required": []string{"instance"},
			},
		},
		{
			"name":        "mysql_query",
			"description": "在指定 MySQL 实例上执行经过 AST 安全校验的 SQL。读操作自动限制 LIMIT 并脱敏敏感列；写操作可能需要人工审批（返回 approval_id）。",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"instance":    map[string]any{"type": "string", "description": "MySQL 实例逻辑名"},
					"sql":         map[string]any{"type": "string", "description": "单条 SQL 语句"},
					"reason":      map[string]any{"type": "string", "description": "操作原因说明（需要审批时展示给管理员）"},
					"approval_id": map[string]any{"type": "string", "description": "已批准的审批单 ID（仅在审批通过后重试时填写）"},
				},
				"required": []string{"instance", "sql"},
			},
		},
		{
			"name":        "ssh_list_templates",
			"description": "列出指定 SSH 实例允许的目录、模式及预定义安全命令模板。",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"instance": map[string]any{"type": "string", "description": "SSH 实例逻辑名"},
				},
				"required": []string{"instance"},
			},
		},
		{
			"name":        "ssh_exec",
			"description": "在指定 SSH 实例上执行非交互式命令（经过 Shell AST 白名单与目录边界校验）或调用安全命令模板。",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"instance":    map[string]any{"type": "string", "description": "SSH 实例逻辑名"},
					"command":     map[string]any{"type": "string", "description": "受限模式下执行的 Shell 命令"},
					"template_id": map[string]any{"type": "string", "description": "安全命令模板 ID"},
					"params":      map[string]any{"type": "object", "description": "模板参数键值映射"},
					"reason":      map[string]any{"type": "string", "description": "操作原因说明"},
					"approval_id": map[string]any{"type": "string", "description": "已批准的审批单 ID"},
				},
				"required": []string{"instance"},
			},
		},
		{
			"name":        "check_approval",
			"description": "查询指定审批单的当前状态（pending / approved / rejected / expired / executed）。",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"approval_id": map[string]any{"type": "string", "description": "审批单 ID"},
				},
				"required": []string{"approval_id"},
			},
		},
	}
}

func extractBearer(c *gin.Context) string {
	h := strings.TrimSpace(c.GetHeader("Authorization"))
	if strings.HasPrefix(strings.ToLower(h), "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	if k := strings.TrimSpace(c.GetHeader("X-Agent-Token")); k != "" {
		return k
	}
	return ""
}

// Handle handles MCP Streamable HTTP JSON-RPC 2.0 POST requests (single or batch) at /mcp.
func (s *Server) Handle(c *gin.Context) {
	agent, err := s.gw.VerifyAgentToken(extractBearer(c))
	if err != nil {
		c.JSON(http.StatusUnauthorized, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32001, Message: err.Error()},
		})
		return
	}

	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, 1<<20))
	if err != nil {
		c.JSON(http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "failed to read request body"},
		})
		return
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		c.JSON(http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "empty JSON-RPC request"},
		})
		return
	}

	if trimmed[0] == '[' {
		var batch []jsonRPCRequest
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			c.JSON(http.StatusBadRequest, jsonRPCResponse{
				JSONRPC: "2.0",
				Error:   &jsonRPCError{Code: -32700, Message: "invalid JSON-RPC batch request"},
			})
			return
		}
		if len(batch) == 0 {
			c.JSON(http.StatusBadRequest, jsonRPCResponse{
				JSONRPC: "2.0",
				Error:   &jsonRPCError{Code: -32600, Message: "empty JSON-RPC batch"},
			})
			return
		}
		if len(batch) > 50 {
			c.JSON(http.StatusBadRequest, jsonRPCResponse{
				JSONRPC: "2.0",
				Error:   &jsonRPCError{Code: -32600, Message: "batch size exceeds limit (50)"},
			})
			return
		}
		resps := make([]jsonRPCResponse, 0, len(batch))
		rateLimitedCount := 0
		for _, req := range batch {
			resp, hasResp, rateLimited := s.dispatchOne(c, agent, req)
			if hasResp {
				resps = append(resps, resp)
				if rateLimited {
					rateLimitedCount++
				}
			}
		}
		if len(resps) == 0 {
			c.Status(http.StatusAccepted)
			return
		}
		if rateLimitedCount == len(resps) {
			c.JSON(http.StatusTooManyRequests, resps)
			return
		}
		c.JSON(http.StatusOK, resps)
		return
	}

	var req jsonRPCRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		c.JSON(http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "invalid JSON-RPC request"},
		})
		return
	}

	resp, hasResp, rateLimited := s.dispatchOne(c, agent, req)
	if !hasResp {
		c.Status(http.StatusAccepted)
		return
	}
	status := http.StatusOK
	if rateLimited {
		status = http.StatusTooManyRequests
	}
	c.JSON(status, resp)
}

func isRateLimitExemptMethod(method string) bool {
	switch method {
	case "initialize", "notifications/initialized", "notifications/cancelled":
		return true
	}
	return false
}

func (s *Server) dispatchOne(c *gin.Context, agent *db.Agent, req jsonRPCRequest) (jsonRPCResponse, bool, bool) {
	if !isRateLimitExemptMethod(req.Method) {
		if err := s.gw.ConsumeAgentRateLimit(agent); err != nil {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32029, Message: err.Error()},
			}, true, true
		}
	}

	switch req.Method {
	case "initialize":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2025-03-26",
				"serverInfo": map[string]any{
					"name":    "ai-infra-gateway",
					"version": "1.0.0",
				},
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
			},
		}, true, false
	case "notifications/initialized", "notifications/cancelled":
		return jsonRPCResponse{}, false, false
	case "ping":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}, true, false
	case "tools/list":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": toolDefinitions()},
		}, true, false
	case "tools/call":
		var tp toolCallParams
		if err := json.Unmarshal(req.Params, &tp); err != nil {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: "invalid tool call params"},
			}, true, false
		}
		resObj, isErr := s.callTool(c, agent, tp)
		textBytes, _ := json.MarshalIndent(resObj, "", "  ")
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": string(textBytes)},
				},
				"isError": isErr,
			},
		}, true, false
	default:
		if strings.HasPrefix(req.Method, "notifications/") && req.ID == nil {
			return jsonRPCResponse{}, false, false
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: "method not found: " + req.Method},
		}, true, false
	}
}

func (s *Server) callTool(c *gin.Context, agent *db.Agent, tp toolCallParams) (any, bool) {
	switch tp.Name {
	case "list_instances":
		items, err := s.gw.ListInstances(agent)
		if err != nil {
			return map[string]any{"status": "error", "message": err.Error()}, true
		}
		return map[string]any{"status": "ok", "instances": items}, false

	case "mysql_schema":
		var args struct {
			Instance string `json:"instance"`
			Table    string `json:"table"`
		}
		if err := json.Unmarshal(tp.Arguments, &args); err != nil {
			return map[string]any{"status": "error", "message": err.Error()}, true
		}
		resp, err := s.gw.MySQLSchema(c.Request.Context(), agent, args.Instance, args.Table)
		if err != nil {
			return map[string]any{"status": "error", "message": err.Error()}, true
		}
		return resp, resp.Status == "error" || resp.Status == "denied" || resp.Status == "nonzero"

	case "mysql_query":
		var args service.MySQLQueryInput
		if err := json.Unmarshal(tp.Arguments, &args); err != nil {
			return map[string]any{"status": "error", "message": err.Error()}, true
		}
		resp, err := s.gw.MySQLQuery(c.Request.Context(), agent, args)
		if err != nil {
			return map[string]any{"status": "error", "message": err.Error()}, true
		}
		return resp, resp.Status == "error" || resp.Status == "denied" || resp.Status == "nonzero"

	case "ssh_list_templates":
		var args struct {
			Instance string `json:"instance"`
		}
		if err := json.Unmarshal(tp.Arguments, &args); err != nil {
			return map[string]any{"status": "error", "message": err.Error()}, true
		}
		resp, err := s.gw.SSHListTemplates(agent, args.Instance)
		if err != nil {
			return map[string]any{"status": "error", "message": err.Error()}, true
		}
		return resp, resp.Status == "error" || resp.Status == "denied" || resp.Status == "nonzero"

	case "ssh_exec":
		var args service.SSHExecInput
		if err := json.Unmarshal(tp.Arguments, &args); err != nil {
			return map[string]any{"status": "error", "message": err.Error()}, true
		}
		resp, err := s.gw.SSHExec(c.Request.Context(), agent, args)
		if err != nil {
			return map[string]any{"status": "error", "message": err.Error()}, true
		}
		return resp, resp.Status == "error" || resp.Status == "denied" || resp.Status == "nonzero"

	case "check_approval":
		var args struct {
			ApprovalID string `json:"approval_id"`
		}
		if err := json.Unmarshal(tp.Arguments, &args); err != nil {
			return map[string]any{"status": "error", "message": err.Error()}, true
		}
		resp, err := s.gw.CheckApproval(agent, args.ApprovalID)
		if err != nil {
			return map[string]any{"status": "error", "message": err.Error()}, true
		}
		return resp, resp.Status == "error"

	default:
		return map[string]any{"status": "error", "message": "unknown tool: " + tp.Name}, true
	}
}
