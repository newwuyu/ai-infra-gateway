package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"ai-infra-gateway/internal/approval"
	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/executor"
	"ai-infra-gateway/internal/policy"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

type Gateway struct {
	gdb      *gorm.DB
	cipher   *crypto.Cipher
	approval *approval.Service

	holds   sync.Map
	mu      sync.Mutex
	buckets map[string][]time.Time
}

func NewGateway(gdb *gorm.DB, cipher *crypto.Cipher, appSvc *approval.Service) *Gateway {
	return &Gateway{
		gdb:      gdb,
		cipher:   cipher,
		approval: appSvc,
		buckets:  make(map[string][]time.Time),
	}
}

// ErrRateLimited signals an authenticated Agent exceeded its RPM quota.
var ErrRateLimited = errors.New("rate_limited")

var executeSSHFunc = executor.ExecuteSSH

// VerifyAgentToken authenticates an Agent token and checks enabled state without consuming RPM quota.
func (g *Gateway) VerifyAgentToken(token string) (*db.Agent, error) {
	t := strings.TrimSpace(token)
	if t == "" {
		return nil, errors.New("缺少 Agent Token")
	}
	hash := crypto.HashToken(t)
	var agent db.Agent
	if err := g.gdb.First(&agent, "token_hash = ?", hash).Error; err != nil {
		return nil, errors.New("无效的 Agent Token")
	}
	if !agent.Enabled {
		return nil, errors.New("该 Agent 已被禁用或触发熔断保护")
	}
	return &agent, nil
}

// ConsumeAgentRateLimit charges one request against the Agent's per-minute RPM bucket.
func (g *Gateway) ConsumeAgentRateLimit(agent *db.Agent) error {
	if !g.allowRateLimit(agent.ID, agent.RateLimitRPM) {
		return fmt.Errorf("%w: 触发限流保护（上限 %d 次/分钟）", ErrRateLimited, agent.RateLimitRPM)
	}
	return nil
}

func (g *Gateway) AuthenticateAgent(token string) (*db.Agent, error) {
	agent, err := g.VerifyAgentToken(token)
	if err != nil {
		return nil, err
	}
	if err := g.ConsumeAgentRateLimit(agent); err != nil {
		return nil, err
	}
	return agent, nil
}

func (g *Gateway) allowRateLimit(agentID string, rpm int) bool {
	if rpm <= 0 {
		rpm = 60
	}
	now := time.Now()
	cutoff := now.Add(-time.Minute)

	g.mu.Lock()
	defer g.mu.Unlock()
	ts := g.buckets[agentID]
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= rpm {
		g.buckets[agentID] = kept
		return false
	}
	g.buckets[agentID] = append(kept, now)
	return true
}

func (g *Gateway) recordDenyAndCheckBreaker(agent *db.Agent) {
	_ = g.gdb.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&db.Agent{}).
			Where("id = ?", agent.ID).
			UpdateColumn("consecutive_denies", gorm.Expr("consecutive_denies + 1")).Error; err != nil {
			return err
		}
		if agent.MaxConsecutiveDenies > 0 {
			return tx.Model(&db.Agent{}).
				Where("id = ? AND consecutive_denies >= ?", agent.ID, agent.MaxConsecutiveDenies).
				Update("enabled", false).Error
		}
		return nil
	})
}

func (g *Gateway) resetDenyCounter(agent *db.Agent) {
	_ = g.gdb.Model(&db.Agent{}).
		Where("id = ? AND consecutive_denies > 0", agent.ID).
		Update("consecutive_denies", 0).Error
}

type AuthorizedTargetView struct {
	Name             string   `json:"name"`
	Type             string   `json:"type"` // ssh | mysql
	Env              string   `json:"env"`
	Preset           string   `json:"preset"`
	AllowedDatabases []string `json:"allowed_databases,omitempty"`
	DefaultDB        string   `json:"default_db,omitempty"`
	Description      string   `json:"description,omitempty"`
	Mode             string   `json:"mode,omitempty"`
	LandlockABI      int      `json:"landlock_abi,omitempty"`
}

func (g *Gateway) ListInstances(agent *db.Agent) ([]AuthorizedTargetView, error) {
	traceID := uuid.NewString()
	start := time.Now()
	var policies []db.Policy
	if err := g.gdb.Where("agent_id = ? AND enabled = ?", agent.ID, true).Find(&policies).Error; err != nil {
		g.writeAudit(db.AuditLog{
			TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
			ActionType: "list_instances", Decision: "allow", RuleHit: "agent.list_instances",
			ExecStatus: "error", DurationMs: time.Since(start).Milliseconds(), ResultSummary: err.Error(),
		})
		return nil, err
	}
	out := make([]AuthorizedTargetView, 0, len(policies))
	for _, p := range policies {
		switch p.TargetType {
		case "ssh":
			var h db.SSHHost
			if err := g.gdb.First(&h, "id = ?", p.TargetID).Error; err != nil || !h.Ready || g.Held("ssh:"+h.ID) {
				continue
			}
			v := AuthorizedTargetView{
				Name: h.Name, Type: "ssh", Env: h.Env, Preset: p.Preset,
				Description: h.Description, LandlockABI: h.LandlockABI,
			}
			if r, err := policy.ParseSSHRules(p.RulesJSON); err == nil {
				v.Mode = r.Mode
			}
			out = append(out, v)
		case "mysql":
			var m db.MySQLInstance
			if err := g.gdb.First(&m, "id = ?", p.TargetID).Error; err != nil || !m.Ready || g.Held("policy:"+p.ID) {
				continue
			}
			rules, err := policy.ParseMySQLRules(p.RulesJSON)
			if err != nil {
				continue
			}
			names, err := rules.Databases(m.DefaultDB, true)
			if err != nil || len(names) == 0 {
				continue
			}
			out = append(out, AuthorizedTargetView{
				Name: m.Name, Type: "mysql", Env: m.Env, Preset: p.Preset,
				AllowedDatabases: names, DefaultDB: names[0], Description: m.Description,
			})
		}
	}
	g.writeAudit(db.AuditLog{
		TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
		ActionType: "list_instances", Decision: "allow", RuleHit: "agent.list_instances",
		ExecStatus: "ok", DurationMs: time.Since(start).Milliseconds(),
		ResultSummary: fmt.Sprintf("返回 %d 个授权实例", len(out)),
	})
	return out, nil
}

var errDispatchHeld = errors.New("目标调度暂停，正在变更或等待管理员核查")

// A maintenance hold blocks dispatch but is not an Agent policy violation.
func (g *Gateway) targetDenied(agent *db.Agent, entry db.AuditLog, err error) *ActionResponse {
	entry.Decision, entry.ExecStatus, entry.ResultSummary = "deny", "denied", err.Error()
	entry.RuleHit = "auth.no_policy"
	if errors.Is(err, errDispatchHeld) {
		entry.RuleHit = "dispatch.held"
	} else if entry.ActionType != "ssh_list_templates" {
		g.recordDenyAndCheckBreaker(agent)
	}
	g.writeAudit(entry)
	return &ActionResponse{Status: "denied", TraceID: entry.TraceID, Decision: entry.Decision, RuleHit: entry.RuleHit, Message: entry.ResultSummary}
}

func (g *Gateway) loadMySQLTarget(agentID, name string) (*db.MySQLInstance, *db.Policy, error) {
	var inst db.MySQLInstance
	if err := g.gdb.First(&inst, "name = ?", strings.TrimSpace(name)).Error; err != nil {
		return nil, nil, fmt.Errorf("未找到 MySQL 实例 %q", name)
	}
	var pol db.Policy
	if err := g.gdb.First(&pol, "agent_id = ? AND target_type = 'mysql' AND target_id = ? AND enabled = ?", agentID, inst.ID, true).Error; err != nil {
		return nil, nil, fmt.Errorf("该 Agent 未获授权访问 MySQL 实例 %q", name)
	}
	if g.Held("policy:" + pol.ID) {
		return nil, nil, errDispatchHeld
	}
	if !inst.Ready {
		return nil, nil, fmt.Errorf("MySQL 实例 %q 尚未通过纳管检测", name)
	}
	return &inst, &pol, nil
}

func (g *Gateway) loadSSHTarget(agentID, name string) (*db.SSHHost, *db.Policy, error) {
	var host db.SSHHost
	if err := g.gdb.First(&host, "name = ?", strings.TrimSpace(name)).Error; err != nil {
		return nil, nil, fmt.Errorf("未找到 SSH 主机 %q", name)
	}
	var pol db.Policy
	if err := g.gdb.First(&pol, "agent_id = ? AND target_type = 'ssh' AND target_id = ? AND enabled = ?", agentID, host.ID, true).Error; err != nil {
		return nil, nil, fmt.Errorf("该 Agent 未获授权访问 SSH 主机 %q", name)
	}
	if g.Held("ssh:" + host.ID) {
		return nil, nil, errDispatchHeld
	}
	if !host.Ready {
		return nil, nil, fmt.Errorf("SSH 主机 %q 尚未通过 Landlock 纳管初始化", name)
	}
	return &host, &pol, nil
}

type ActionResponse struct {
	Status     string `json:"status"` // ok | pending_approval | denied | error
	TraceID    string `json:"trace_id"`
	Decision   string `json:"decision"`
	RuleHit    string `json:"rule_hit"`
	Message    string `json:"message"`
	ApprovalID string `json:"approval_id,omitempty"`
	Rewritten  string `json:"rewritten,omitempty"`
	Data       any    `json:"data,omitempty"`
}

func (g *Gateway) writeAudit(logEntry db.AuditLog) {
	if logEntry.ID == "" {
		logEntry.ID = uuid.NewString()
	}
	if len(logEntry.ResultSummary) > 4000 {
		logEntry.ResultSummary, _ = crypto.TruncateString(logEntry.ResultSummary, 4000)
	}
	if err := g.gdb.Create(&logEntry).Error; err != nil {
		log.Printf("[WARN] writeAudit failed (trace=%s action=%s): %v", logEntry.TraceID, logEntry.ActionType, err)
	}
}

func (g *Gateway) MySQLSchema(ctx context.Context, agent *db.Agent, instanceName, table string) (*ActionResponse, error) {
	traceID := uuid.NewString()
	start := time.Now()
	inst, pol, err := g.loadMySQLTarget(agent.ID, instanceName)
	if err != nil {
		return g.targetDenied(agent, db.AuditLog{
			TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
			TargetType: "mysql", TargetName: instanceName, ActionType: "mysql_schema", RawInput: table,
		}, err), nil
	}
	rules, err := policy.ParseMySQLRules(pol.RulesJSON)
	if err != nil {
		return nil, err
	}
	if _, err := rules.BindDatabases(inst.DefaultDB); err != nil {
		return g.targetDenied(agent, db.AuditLog{TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name, TargetType: "mysql", TargetID: inst.ID, TargetName: inst.Name, ActionType: "mysql_schema", RawInput: table}, err), nil
	}
	schema, err := executor.GetMySQLSchema(ctx, g.cipher, inst, pol, table, rules)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		g.writeAudit(db.AuditLog{
			TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
			TargetType: "mysql", TargetID: inst.ID, TargetName: inst.Name, ActionType: "mysql_schema",
			RawInput: table, Decision: "allow", RuleHit: "mysql.schema", ExecStatus: "error",
			DurationMs: dur, ResultSummary: err.Error(),
		})
		return &ActionResponse{Status: "error", TraceID: traceID, Decision: "allow", RuleHit: "mysql.schema", Message: err.Error()}, nil
	}
	g.resetDenyCounter(agent)
	g.writeAudit(db.AuditLog{
		TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
		TargetType: "mysql", TargetID: inst.ID, TargetName: inst.Name, ActionType: "mysql_schema",
		RawInput: table, Decision: "allow", RuleHit: "mysql.schema", ExecStatus: "ok",
		DurationMs: dur, ResultSummary: fmt.Sprintf("返回 %d 张表结构", len(schema.Tables)),
	})
	return &ActionResponse{Status: "ok", TraceID: traceID, Decision: "allow", RuleHit: "mysql.schema", Message: "ok", Data: schema}, nil
}

type MySQLQueryInput struct {
	Instance   string `json:"instance"`
	SQL        string `json:"sql"`
	Reason     string `json:"reason"`
	ApprovalID string `json:"approval_id"`
}

func mysqlEnvFingerprint(inst *db.MySQLInstance, pol *db.Policy) string {
	return fmt.Sprintf("%s:%d/%s|pol:%s", inst.Host, inst.Port, inst.DefaultDB, pol.ID)
}

func sshEnvFingerprint(host *db.SSHHost, pol *db.Policy, rules policy.SSHRules) string {
	return fmt.Sprintf("%s:%d@%s|%s|%s|pol:%s", host.Host, host.Port, host.ExecUser, host.HostKeyFP, strings.TrimSpace(rules.WorkingDir), pol.ID)
}

func (g *Gateway) MySQLQuery(ctx context.Context, agent *db.Agent, in MySQLQueryInput) (*ActionResponse, error) {
	traceID := uuid.NewString()
	start := time.Now()
	inst, pol, err := g.loadMySQLTarget(agent.ID, in.Instance)
	if err != nil {
		return g.targetDenied(agent, db.AuditLog{
			TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
			TargetType: "mysql", TargetName: in.Instance, ActionType: "mysql_query", RawInput: in.SQL,
		}, err), nil
	}

	rules, err := policy.ParseMySQLRules(pol.RulesJSON)
	if err != nil {
		return nil, err
	}
	rules, err = rules.BindDatabases(inst.DefaultDB)
	if err != nil {
		return g.targetDenied(agent, db.AuditLog{TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name, TargetType: "mysql", TargetID: inst.ID, TargetName: inst.Name, ActionType: "mysql_query", RawInput: in.SQL}, err), nil
	}
	ev := policy.EvaluateMySQL(in.SQL, rules)
	if ev.Decision == policy.DecisionDeny {
		g.recordDenyAndCheckBreaker(agent)
		g.writeAudit(db.AuditLog{
			TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
			TargetType: "mysql", TargetID: inst.ID, TargetName: inst.Name, ActionType: "mysql_query",
			RawInput: in.SQL, Decision: string(ev.Decision), RuleHit: ev.RuleHit,
			ExecStatus: "denied", DurationMs: time.Since(start).Milliseconds(), ResultSummary: ev.Reason,
		})
		return &ActionResponse{
			Status: "denied", TraceID: traceID, Decision: string(ev.Decision),
			RuleHit: ev.RuleHit, Message: ev.Reason,
		}, nil
	}

	// Validate required RO/RW credentials BEFORE creating or consuming an approval ticket.
	if err := executor.CheckMySQLCredentials(g.cipher, inst, pol, ev.UseRW); err != nil {
		g.writeAudit(db.AuditLog{
			TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
			TargetType: "mysql", TargetID: inst.ID, TargetName: inst.Name, ActionType: "mysql_query",
			RawInput: in.SQL, RewrittenInput: ev.Rewritten,
			Decision: string(ev.Decision), RuleHit: "mysql.credentials_missing", ApprovalID: in.ApprovalID,
			ExecStatus: "error", DurationMs: time.Since(start).Milliseconds(), ResultSummary: err.Error(),
		})
		return &ActionResponse{
			Status: "error", TraceID: traceID, Decision: string(ev.Decision),
			RuleHit: "mysql.credentials_missing", ApprovalID: in.ApprovalID, Rewritten: ev.Rewritten, Message: err.Error(),
		}, nil
	}

	usedApprovalID := ""
	if ev.Decision == policy.DecisionRequireApproval {
		envFP := mysqlEnvFingerprint(inst, pol)
		if strings.TrimSpace(in.ApprovalID) == "" {
			ticket, err := g.approval.CreatePending(approval.CreateParams{
				TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
				TargetType: "mysql", TargetID: inst.ID, TargetName: inst.Name,
				ActionType: "mysql_query", EnvFingerprint: envFP, RawPayload: in.SQL,
				NormalizedPayload: ev.Rewritten, Reason: in.Reason,
				ImpactPreview: fmt.Sprintf("语句类型: %s | 涉及表: %s", ev.StatementType, strings.Join(ev.Tables, ", ")),
			})
			if err != nil {
				return nil, err
			}
			g.writeAudit(db.AuditLog{
				TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
				TargetType: "mysql", TargetID: inst.ID, TargetName: inst.Name, ActionType: "mysql_query",
				RawInput: in.SQL, RewrittenInput: ev.Rewritten,
				Decision: string(ev.Decision), RuleHit: ev.RuleHit, ApprovalID: ticket.ID,
				ExecStatus: "pending", DurationMs: time.Since(start).Milliseconds(),
				ResultSummary: "等待人工审批: " + ticket.ID,
			})
			return &ActionResponse{
				Status: "pending_approval", TraceID: traceID, Decision: string(ev.Decision),
				RuleHit: ev.RuleHit, ApprovalID: ticket.ID, Rewritten: ev.Rewritten,
				Message: fmt.Sprintf("操作需要人工审批，approval_id=%s。请在后台批准后携带该 approval_id 重试相同请求。", ticket.ID),
			}, nil
		}
		ticket, err := g.approval.VerifyAndConsume(in.ApprovalID, agent.ID, "mysql", inst.ID, "mysql_query", envFP, ev.Rewritten)
		if err != nil {
			g.writeAudit(db.AuditLog{
				TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
				TargetType: "mysql", TargetID: inst.ID, TargetName: inst.Name, ActionType: "mysql_query",
				RawInput: in.SQL, RewrittenInput: ev.Rewritten,
				Decision: "deny", RuleHit: "approval.invalid", ApprovalID: in.ApprovalID,
				ExecStatus: "denied", DurationMs: time.Since(start).Milliseconds(),
				ResultSummary: err.Error(),
			})
			return &ActionResponse{
				Status: "denied", TraceID: traceID, Decision: "deny",
				RuleHit: "approval.invalid", ApprovalID: in.ApprovalID, Message: err.Error(),
			}, nil
		}
		usedApprovalID = ticket.ID
	}

	res, err := executor.ExecuteMySQL(ctx, g.cipher, inst, pol, ev.Rewritten, ev.UseRW, rules)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		if usedApprovalID != "" {
			g.approval.RecordExecutionOutcome(usedApprovalID, "已消费但执行失败: "+err.Error())
		}
		g.writeAudit(db.AuditLog{
			TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
			TargetType: "mysql", TargetID: inst.ID, TargetName: inst.Name, ActionType: "mysql_query",
			RawInput: in.SQL, RewrittenInput: ev.Rewritten,
			Decision: string(ev.Decision), RuleHit: ev.RuleHit, ApprovalID: usedApprovalID,
			ExecStatus: "error", DurationMs: dur, ResultSummary: err.Error(),
		})
		return &ActionResponse{
			Status: "error", TraceID: traceID, Decision: string(ev.Decision),
			RuleHit: ev.RuleHit, ApprovalID: usedApprovalID, Rewritten: ev.Rewritten, Message: err.Error(),
		}, nil
	}

	g.resetDenyCounter(agent)
	summaryBytes, _ := json.Marshal(res)
	summaryStr, _ := crypto.TruncateString(string(summaryBytes), 2000)
	affLabel := fmt.Sprintf("rows=%d", res.RowCount)
	if ev.UseRW {
		affLabel = fmt.Sprintf("affected=%d", res.AffectedRows)
	}
	g.writeAudit(db.AuditLog{
		TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
		TargetType: "mysql", TargetID: inst.ID, TargetName: inst.Name, ActionType: "mysql_query",
		RawInput: in.SQL, RewrittenInput: ev.Rewritten,
		Decision: string(ev.Decision), RuleHit: ev.RuleHit, ApprovalID: usedApprovalID,
		ExecStatus: "ok", DurationMs: dur, AffectedOrExit: affLabel, ResultSummary: summaryStr,
	})
	return &ActionResponse{
		Status: "ok", TraceID: traceID, Decision: string(ev.Decision),
		RuleHit: ev.RuleHit, ApprovalID: usedApprovalID, Rewritten: ev.Rewritten,
		Message: "ok", Data: res,
	}, nil
}

func (g *Gateway) SSHListTemplates(agent *db.Agent, hostName string) (*ActionResponse, error) {
	traceID := uuid.NewString()
	start := time.Now()
	host, pol, err := g.loadSSHTarget(agent.ID, hostName)
	if err != nil {
		return g.targetDenied(agent, db.AuditLog{
			TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
			TargetType: "ssh", TargetName: hostName, ActionType: "ssh_list_templates",
			DurationMs: time.Since(start).Milliseconds(),
		}, err), nil
	}
	rules, err := policy.ParseSSHRules(pol.RulesJSON)
	if err != nil {
		return nil, err
	}
	g.writeAudit(db.AuditLog{
		TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
		TargetType: "ssh", TargetID: host.ID, TargetName: host.Name, ActionType: "ssh_list_templates",
		Decision: "allow", RuleHit: "ssh.list_templates", ExecStatus: "ok",
		DurationMs: time.Since(start).Milliseconds(), ResultSummary: fmt.Sprintf("返回 %d 个命令模板", len(rules.Templates)),
	})
	return &ActionResponse{
		Status: "ok", TraceID: traceID, Decision: "allow", RuleHit: "ssh.list_templates",
		Message: "ok",
		Data: map[string]any{
			"mode":         rules.Mode,
			"working_dir":  rules.WorkingDir,
			"path_rules":   rules.PathRules,
			"landlock_abi": host.LandlockABI,
			"templates":    rules.Templates,
		},
	}, nil
}

type SSHExecInput struct {
	Instance   string            `json:"instance"`
	Command    string            `json:"command"`
	TemplateID string            `json:"template_id"`
	Params     map[string]string `json:"params"`
	Reason     string            `json:"reason"`
	ApprovalID string            `json:"approval_id"`
}

func (g *Gateway) SSHExec(ctx context.Context, agent *db.Agent, in SSHExecInput) (*ActionResponse, error) {
	traceID := uuid.NewString()
	start := time.Now()
	rawDisplay := in.Command
	if in.TemplateID != "" {
		b, _ := json.Marshal(in.Params)
		rawDisplay = fmt.Sprintf("template:%s params:%s", in.TemplateID, string(b))
	}

	host, pol, err := g.loadSSHTarget(agent.ID, in.Instance)
	if err != nil {
		return g.targetDenied(agent, db.AuditLog{
			TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
			TargetType: "ssh", TargetName: in.Instance, ActionType: "ssh_exec", RawInput: rawDisplay,
		}, err), nil
	}

	rules, err := policy.ParseSSHRules(pol.RulesJSON)
	if err != nil {
		return nil, err
	}

	var ev policy.EvalResult
	if strings.TrimSpace(in.TemplateID) != "" {
		ev = policy.EvaluateSSHTemplate(in.TemplateID, in.Params, rules)
	} else {
		ev = policy.EvaluateSSHCommand(in.Command, rules)
	}

	if ev.Decision == policy.DecisionDeny {
		g.recordDenyAndCheckBreaker(agent)
		g.writeAudit(db.AuditLog{
			TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
			TargetType: "ssh", TargetID: host.ID, TargetName: host.Name, ActionType: "ssh_exec",
			RawInput: rawDisplay, Decision: string(ev.Decision), RuleHit: ev.RuleHit,
			ExecStatus: "denied", DurationMs: time.Since(start).Milliseconds(), ResultSummary: ev.Reason,
		})
		return &ActionResponse{
			Status: "denied", TraceID: traceID, Decision: string(ev.Decision),
			RuleHit: ev.RuleHit, Message: ev.Reason,
		}, nil
	}

	// Validate SSH host readiness & execution key BEFORE creating or consuming an approval ticket.
	if err := executor.CheckSSHCredentials(g.cipher, host); err != nil {
		g.writeAudit(db.AuditLog{
			TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
			TargetType: "ssh", TargetID: host.ID, TargetName: host.Name, ActionType: "ssh_exec",
			RawInput: rawDisplay, RewrittenInput: ev.Rewritten,
			Decision: string(ev.Decision), RuleHit: "ssh.credentials_missing", ApprovalID: in.ApprovalID,
			ExecStatus: "error", DurationMs: time.Since(start).Milliseconds(), ResultSummary: err.Error(),
		})
		return &ActionResponse{
			Status: "error", TraceID: traceID, Decision: string(ev.Decision),
			RuleHit: "ssh.credentials_missing", ApprovalID: in.ApprovalID, Rewritten: ev.Rewritten, Message: err.Error(),
		}, nil
	}

	usedApprovalID := ""
	if ev.Decision == policy.DecisionRequireApproval {
		envFP := sshEnvFingerprint(host, pol, rules)
		if strings.TrimSpace(in.ApprovalID) == "" {
			ticket, err := g.approval.CreatePending(approval.CreateParams{
				TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
				TargetType: "ssh", TargetID: host.ID, TargetName: host.Name,
				ActionType: "ssh_exec", EnvFingerprint: envFP, RawPayload: rawDisplay,
				NormalizedPayload: ev.Rewritten, Reason: in.Reason,
				ImpactPreview: fmt.Sprintf("子命令: %s | Landlock ABI v%d", strings.Join(ev.Commands, ", "), host.LandlockABI),
			})
			if err != nil {
				return nil, err
			}
			g.writeAudit(db.AuditLog{
				TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
				TargetType: "ssh", TargetID: host.ID, TargetName: host.Name, ActionType: "ssh_exec",
				RawInput: rawDisplay, RewrittenInput: ev.Rewritten,
				Decision: string(ev.Decision), RuleHit: ev.RuleHit, ApprovalID: ticket.ID,
				ExecStatus: "pending", DurationMs: time.Since(start).Milliseconds(),
				ResultSummary: "等待人工审批: " + ticket.ID,
			})
			return &ActionResponse{
				Status: "pending_approval", TraceID: traceID, Decision: string(ev.Decision),
				RuleHit: ev.RuleHit, ApprovalID: ticket.ID, Rewritten: ev.Rewritten,
				Message: fmt.Sprintf("命令需要人工审批，approval_id=%s。请在后台批准后携带该 approval_id 重试相同请求。", ticket.ID),
			}, nil
		}
		ticket, err := g.approval.VerifyAndConsume(in.ApprovalID, agent.ID, "ssh", host.ID, "ssh_exec", envFP, ev.Rewritten)
		if err != nil {
			g.writeAudit(db.AuditLog{
				TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
				TargetType: "ssh", TargetID: host.ID, TargetName: host.Name, ActionType: "ssh_exec",
				RawInput: rawDisplay, RewrittenInput: ev.Rewritten,
				Decision: "deny", RuleHit: "approval.invalid", ApprovalID: in.ApprovalID,
				ExecStatus: "denied", DurationMs: time.Since(start).Milliseconds(), ResultSummary: err.Error(),
			})
			return &ActionResponse{
				Status: "denied", TraceID: traceID, Decision: "deny",
				RuleHit: "approval.invalid", ApprovalID: in.ApprovalID, Message: err.Error(),
			}, nil
		}
		usedApprovalID = ticket.ID
	}

	res, err := executeSSHFunc(ctx, g.cipher, host, ev.Rewritten, rules)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		if usedApprovalID != "" {
			g.approval.RecordExecutionOutcome(usedApprovalID, "已消费但执行失败: "+err.Error())
		}
		g.writeAudit(db.AuditLog{
			TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
			TargetType: "ssh", TargetID: host.ID, TargetName: host.Name, ActionType: "ssh_exec",
			RawInput: rawDisplay, RewrittenInput: ev.Rewritten,
			Decision: string(ev.Decision), RuleHit: ev.RuleHit, ApprovalID: usedApprovalID,
			ExecStatus: "error", DurationMs: dur, ResultSummary: err.Error(),
		})
		return &ActionResponse{
			Status: "error", TraceID: traceID, Decision: string(ev.Decision),
			RuleHit: ev.RuleHit, ApprovalID: usedApprovalID, Rewritten: ev.Rewritten, Message: err.Error(),
		}, nil
	}

	g.resetDenyCounter(agent)
	summary := res.Stdout
	if res.Stderr != "" {
		summary += "\n[STDERR]\n" + res.Stderr
	}
	summary, _ = crypto.TruncateString(summary, 2000)
	execStatus := "ok"
	respStatus := "ok"
	respMsg := "ok"
	if res.ExitCode != 0 {
		execStatus = "nonzero"
		respStatus = "nonzero"
		respMsg = fmt.Sprintf("命令退出码 %d", res.ExitCode)
		if usedApprovalID != "" {
			g.approval.RecordExecutionOutcome(usedApprovalID, fmt.Sprintf("命令已执行，返回非零退出码: exit=%d", res.ExitCode))
		}
	}
	g.writeAudit(db.AuditLog{
		TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
		TargetType: "ssh", TargetID: host.ID, TargetName: host.Name, ActionType: "ssh_exec",
		RawInput: rawDisplay, RewrittenInput: ev.Rewritten,
		Decision: string(ev.Decision), RuleHit: ev.RuleHit, ApprovalID: usedApprovalID,
		ExecStatus: execStatus, DurationMs: dur, AffectedOrExit: fmt.Sprintf("exit=%d", res.ExitCode),
		ResultSummary: summary,
	})
	return &ActionResponse{
		Status: respStatus, TraceID: traceID, Decision: string(ev.Decision),
		RuleHit: ev.RuleHit, ApprovalID: usedApprovalID, Rewritten: ev.Rewritten,
		Message: respMsg, Data: res,
	}, nil
}

func (g *Gateway) CheckApproval(agent *db.Agent, approvalID string) (*ActionResponse, error) {
	traceID := uuid.NewString()
	start := time.Now()
	var req db.ApprovalRequest
	if err := g.gdb.First(&req, "id = ? AND agent_id = ?", approvalID, agent.ID).Error; err != nil {
		g.writeAudit(db.AuditLog{
			TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
			ActionType: "check_approval", RawInput: approvalID, ApprovalID: approvalID,
			Decision: "deny", RuleHit: "approval.not_found", ExecStatus: "error",
			DurationMs: time.Since(start).Milliseconds(), ResultSummary: "未找到对应的审批单",
		})
		return &ActionResponse{Status: "error", TraceID: traceID, Decision: "deny", Message: "未找到对应的审批单"}, nil
	}
	status := req.Status
	now := time.Now()
	if (status == "pending" || status == "approved") && !now.Before(req.ExpiresAt) {
		tx := g.gdb.Model(&db.ApprovalRequest{}).
			Where("id = ? AND status IN ? AND expires_at <= ?", req.ID, []string{"pending", "approved"}, now).
			Update("status", "expired")
		if tx.Error == nil && tx.RowsAffected > 0 {
			status = "expired"
		} else {
			_ = g.gdb.First(&req, "id = ?", req.ID).Error
			status = req.Status
		}
	}
	g.writeAudit(db.AuditLog{
		TraceID: traceID, AgentID: agent.ID, AgentName: agent.Name,
		TargetType: req.TargetType, TargetID: req.TargetID, TargetName: req.TargetName,
		ActionType: "check_approval", RawInput: approvalID, ApprovalID: req.ID,
		Decision: "allow", RuleHit: "approval.check", ExecStatus: "ok",
		DurationMs: time.Since(start).Milliseconds(), ResultSummary: "status=" + status,
	})
	return &ActionResponse{
		Status:     "ok",
		TraceID:    traceID,
		ApprovalID: req.ID,
		Message:    "ok",
		Data: map[string]any{
			"approval_id": req.ID,
			"status":      status,
			"approved_by": req.ApprovedBy,
			"comment":     req.Comment,
			"expires_at":  req.ExpiresAt,
			"command":     req.NormalizedPayload,
		},
	}, nil
}

type DryRunInput struct {
	AgentID    string            `json:"agent_id"`
	TargetType string            `json:"target_type"` // mysql | ssh
	TargetID   string            `json:"target_id"`
	RulesJSON  string            `json:"rules_json"`
	Input      string            `json:"input"`
	TemplateID string            `json:"template_id"`
	Params     map[string]string `json:"params"`
}

func (g *Gateway) DryRun(in DryRunInput) (*policy.EvalResult, error) {
	tType := strings.ToLower(strings.TrimSpace(in.TargetType))
	rulesRaw := strings.TrimSpace(in.RulesJSON)
	storedRules := rulesRaw == "" && in.AgentID != "" && in.TargetID != "" && tType != ""

	if storedRules {
		var pol db.Policy
		if err := g.gdb.First(&pol, "agent_id = ? AND target_type = ? AND target_id = ?", in.AgentID, tType, in.TargetID).Error; err != nil {
			return &policy.EvalResult{
				Decision: policy.DecisionDeny,
				RuleHit:  "auth.no_policy",
				Reason:   "该 Agent 与目标之间尚未绑定权限策略",
			}, nil
		}
		rulesRaw = pol.RulesJSON
	}

	switch tType {
	case "mysql":
		rules, err := policy.ParseMySQLRules(rulesRaw)
		if err != nil {
			return nil, fmt.Errorf("MySQL 规则无效: %w", err)
		}
		if storedRules {
			var inst db.MySQLInstance
			if err := g.gdb.First(&inst, "id = ?", in.TargetID).Error; err != nil {
				return nil, err
			}
			rules, err = rules.BindDatabases(inst.DefaultDB)
			if err != nil {
				return nil, err
			}
		}
		res := policy.EvaluateMySQL(in.Input, rules)
		return &res, nil
	case "ssh":
		rules, err := policy.ParseSSHRules(rulesRaw)
		if err != nil {
			return nil, fmt.Errorf("SSH 规则无效: %w", err)
		}
		var res policy.EvalResult
		if strings.TrimSpace(in.TemplateID) != "" {
			res = policy.EvaluateSSHTemplate(in.TemplateID, in.Params, rules)
		} else {
			res = policy.EvaluateSSHCommand(in.Input, rules)
		}
		return &res, nil
	default:
		return nil, errors.New("请指定有效的目标类型 (mysql 或 ssh)")
	}
}
