package approval

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

const SettingKeyWebhook = "webhook_config"

// WebhookConfig configures outbound notifications for pending approval requests.
type WebhookConfig struct {
	Enabled   bool   `json:"enabled"`
	Provider  string `json:"provider"` // generic | feishu | dingtalk | telegram | bark
	URL       string `json:"url"`
	Secret    string `json:"secret,omitempty"`     // e.g. Telegram Bot Token or Bark/custom token
	ChatID    string `json:"chat_id,omitempty"`    // e.g. Telegram chat_id
	PublicURL string `json:"public_url,omitempty"` // Console URL link included in alert
}

type Service struct {
	gdb        *gorm.DB
	cipher     *crypto.Cipher
	ttl        time.Duration
	httpClient *http.Client
}

func NewService(gdb *gorm.DB, cipher *crypto.Cipher, ttlMinutes int) *Service {
	if ttlMinutes <= 0 {
		ttlMinutes = 5
	}
	return &Service{
		gdb:        gdb,
		cipher:     cipher,
		ttl:        time.Duration(ttlMinutes) * time.Minute,
		httpClient: &http.Client{Timeout: 6 * time.Second},
	}
}

// ComputeRequestHash creates a canonical tamper-evident fingerprint for an approval ticket,
// binding the target connection & execution environment fingerprint to prevent post-approval drift.
func ComputeRequestHash(agentID, targetType, targetID, actionType, envFingerprint, normalizedPayload string) string {
	h := sha256.New()
	h.Write([]byte(agentID))
	h.Write([]byte("\x00"))
	h.Write([]byte(targetType))
	h.Write([]byte("\x00"))
	h.Write([]byte(targetID))
	h.Write([]byte("\x00"))
	h.Write([]byte(actionType))
	h.Write([]byte("\x00"))
	h.Write([]byte(strings.TrimSpace(envFingerprint)))
	h.Write([]byte("\x00"))
	h.Write([]byte(strings.TrimSpace(normalizedPayload)))
	return hex.EncodeToString(h.Sum(nil))
}

type CreateParams struct {
	TraceID           string
	AgentID           string
	AgentName         string
	TargetType        string
	TargetID          string
	TargetName        string
	ActionType        string
	EnvFingerprint    string
	RawPayload        string
	NormalizedPayload string
	Reason            string
	ImpactPreview     string
}

func (s *Service) CreatePending(p CreateParams) (*db.ApprovalRequest, error) {
	reqHash := ComputeRequestHash(p.AgentID, p.TargetType, p.TargetID, p.ActionType, p.EnvFingerprint, p.NormalizedPayload)
	req := &db.ApprovalRequest{
		ID:                uuid.NewString(),
		TraceID:           p.TraceID,
		AgentID:           p.AgentID,
		AgentName:         p.AgentName,
		TargetType:        p.TargetType,
		TargetID:          p.TargetID,
		TargetName:        p.TargetName,
		ActionType:        p.ActionType,
		RawPayload:        p.RawPayload,
		NormalizedPayload: p.NormalizedPayload,
		RequestHash:       reqHash,
		Reason:            p.Reason,
		ImpactPreview:     p.ImpactPreview,
		Status:            "pending",
		ExpiresAt:         time.Now().Add(s.ttl),
	}
	if err := s.gdb.Create(req).Error; err != nil {
		return nil, err
	}
	go s.notifyPending(req)
	return req, nil
}

// VerifyAndConsume atomically validates that an approval ticket is approved, unexpired,
// matches the exact request & environment hash, and marks it executed (single-use anti-replay).
func (s *Service) VerifyAndConsume(approvalID, agentID, targetType, targetID, actionType, envFingerprint, normalizedPayload string) (*db.ApprovalRequest, error) {
	var req db.ApprovalRequest
	if err := s.gdb.First(&req, "id = ?", approvalID).Error; err != nil {
		return nil, errors.New("未找到对应的审批单")
	}
	if req.AgentID != agentID || req.TargetType != targetType || req.TargetID != targetID || req.ActionType != actionType {
		return nil, errors.New("审批单与当前 Agent / 目标 / 操作类型不匹配")
	}
	expectedHash := ComputeRequestHash(agentID, targetType, targetID, actionType, envFingerprint, normalizedPayload)
	if req.RequestHash != expectedHash {
		return nil, errors.New("请求内容或目标环境已变更，与审批单不一致（防篡改哈希校验失败）")
	}
	now := time.Now()
	if req.Status == "pending" {
		if !now.Before(req.ExpiresAt) {
			_ = s.gdb.Model(&db.ApprovalRequest{}).
				Where("id = ? AND status = ? AND expires_at <= ?", approvalID, "pending", now).
				Update("status", "expired").Error
			return nil, errors.New("审批单已过期")
		}
		return nil, errors.New("审批单仍在等待人工批准")
	}
	if req.Status == "rejected" {
		return nil, errors.New("审批单已被拒绝")
	}
	if req.Status == "executed" {
		return nil, errors.New("审批单已被使用过（单次有效）")
	}
	if req.Status != "approved" {
		return nil, fmt.Errorf("审批单状态无效: %s", req.Status)
	}
	if !now.Before(req.ExpiresAt) {
		_ = s.gdb.Model(&db.ApprovalRequest{}).
			Where("id = ? AND status = ? AND expires_at <= ?", approvalID, "approved", now).
			Update("status", "expired").Error
		return nil, errors.New("审批单已过期，请重新发起")
	}

	tx := s.gdb.Model(&db.ApprovalRequest{}).
		Where("id = ? AND status = ? AND expires_at > ?", approvalID, "approved", now).
		Update("status", "executed")
	if tx.Error != nil {
		return nil, tx.Error
	}
	if tx.RowsAffected == 0 {
		return nil, errors.New("审批单已被并发消费或已过期")
	}
	req.Status = "executed"
	return &req, nil
}

func (s *Service) Approve(id, approver, comment string) (*db.ApprovalRequest, error) {
	now := time.Now()
	// Extend validity from approval time so the Agent has time to retry.
	newExp := now.Add(s.ttl)
	tx := s.gdb.Model(&db.ApprovalRequest{}).
		Where("id = ? AND status = ? AND expires_at > ?", id, "pending", now).
		Updates(map[string]any{
			"status":      "approved",
			"approved_by": approver,
			"comment":     comment,
			"expires_at":  newExp,
		})
	if tx.Error != nil {
		return nil, tx.Error
	}
	if tx.RowsAffected == 0 {
		var req db.ApprovalRequest
		if err := s.gdb.First(&req, "id = ?", id).Error; err != nil {
			return nil, errors.New("审批单不存在")
		}
		if req.Status == "pending" && !now.Before(req.ExpiresAt) {
			_ = s.gdb.Model(&db.ApprovalRequest{}).
				Where("id = ? AND status = ? AND expires_at <= ?", id, "pending", now).
				Update("status", "expired").Error
			return nil, errors.New("审批单已过期")
		}
		return nil, fmt.Errorf("当前状态 %s 不可审批", req.Status)
	}
	var updated db.ApprovalRequest
	if err := s.gdb.First(&updated, "id = ?", id).Error; err != nil {
		return nil, err
	}
	return &updated, nil
}

func (s *Service) Reject(id, approver, comment string) (*db.ApprovalRequest, error) {
	now := time.Now()
	tx := s.gdb.Model(&db.ApprovalRequest{}).
		Where("id = ? AND status = ? AND expires_at > ?", id, "pending", now).
		Updates(map[string]any{
			"status":      "rejected",
			"approved_by": approver,
			"comment":     comment,
		})
	if tx.Error != nil {
		return nil, tx.Error
	}
	if tx.RowsAffected == 0 {
		var req db.ApprovalRequest
		if err := s.gdb.First(&req, "id = ?", id).Error; err != nil {
			return nil, errors.New("审批单不存在")
		}
		if req.Status == "pending" && !now.Before(req.ExpiresAt) {
			_ = s.gdb.Model(&db.ApprovalRequest{}).
				Where("id = ? AND status = ? AND expires_at <= ?", id, "pending", now).
				Update("status", "expired").Error
			return nil, errors.New("审批单已过期")
		}
		return nil, fmt.Errorf("当前状态 %s 不可拒绝", req.Status)
	}
	var updated db.ApprovalRequest
	if err := s.gdb.First(&updated, "id = ?", id).Error; err != nil {
		return nil, err
	}
	return &updated, nil
}

// RecordExecutionOutcome stores execution failure context in the dedicated exec_outcome column
// so the admin's original approval comment and ticket status are never overwritten.
func (s *Service) RecordExecutionOutcome(approvalID, note string) {
	if strings.TrimSpace(approvalID) == "" {
		return
	}
	trimmed := strings.TrimSpace(note)
	if len(trimmed) > 500 {
		trimmed, _ = crypto.TruncateString(trimmed, 500)
	}
	if err := s.gdb.Model(&db.ApprovalRequest{}).
		Where("id = ? AND status = ?", approvalID, "executed").
		Update("exec_outcome", trimmed).Error; err != nil {
		log.Printf("[WARN] RecordExecutionOutcome failed (approval=%s): %v", approvalID, err)
	}
}

// InvalidatePendingByTarget expires all pending or approved (unconsumed) tickets for a target
// whenever its connection address, database, or execution configuration changes.
func (s *Service) InvalidatePendingByTarget(targetType, targetID, reason string) error {
	return s.gdb.Model(&db.ApprovalRequest{}).
		Where("target_type = ? AND target_id = ? AND status IN ?", targetType, targetID, []string{"pending", "approved"}).
		Updates(map[string]any{
			"status":  "expired",
			"comment": reason,
		}).Error
}

// InvalidatePendingByPolicy expires unconsumed tickets belonging to an agent+target policy.
func (s *Service) InvalidatePendingByPolicy(agentID, targetType, targetID, reason string) error {
	return s.gdb.Model(&db.ApprovalRequest{}).
		Where("agent_id = ? AND target_type = ? AND target_id = ? AND status IN ?", agentID, targetType, targetID, []string{"pending", "approved"}).
		Updates(map[string]any{
			"status":  "expired",
			"comment": reason,
		}).Error
}

func (s *Service) GetWebhookConfig() (*WebhookConfig, error) {
	var row db.SystemSetting
	if err := s.gdb.Where(&db.SystemSetting{Key: SettingKeyWebhook}).First(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return &WebhookConfig{Provider: "feishu"}, nil
		}
		return nil, err
	}
	raw, err := s.cipher.Decrypt(row.ValueEnc, "setting:"+SettingKeyWebhook)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(raw)
	var cfg WebhookConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ValidateAndResolveWebhookURL resolves the target webhook endpoint consistently for both
// test delivery and real pending-approval notifications (including Telegram bot URL fallback).
func ValidateAndResolveWebhookURL(cfg *WebhookConfig) (string, error) {
	if cfg == nil {
		return "", errors.New("Webhook 配置为空")
	}
	provider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	targetURL := strings.TrimSpace(cfg.URL)
	if provider == "telegram" {
		if targetURL == "" {
			if strings.TrimSpace(cfg.Secret) == "" {
				return "", errors.New("Telegram 通知需填写 Bot Token（Secret）或完整 sendMessage URL")
			}
			targetURL = fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", strings.TrimSpace(cfg.Secret))
		} else if strings.TrimSpace(cfg.Secret) != "" && !strings.Contains(targetURL, "sendMessage") {
			targetURL = fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", strings.TrimSpace(cfg.Secret))
		}
		if strings.TrimSpace(cfg.ChatID) == "" {
			return "", errors.New("Telegram 通知需填写 Chat ID")
		}
		return targetURL, nil
	}
	if targetURL == "" {
		return "", errors.New("请先填写 Webhook URL")
	}
	return targetURL, nil
}

func (s *Service) SaveWebhookConfig(cfg *WebhookConfig) error {
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	enc, err := s.cipher.Encrypt(b, "setting:"+SettingKeyWebhook)
	if err != nil {
		return err
	}
	row := db.SystemSetting{
		Key:       SettingKeyWebhook,
		ValueEnc:  enc,
		UpdatedAt: time.Now(),
	}
	return s.gdb.Save(&row).Error
}

func (s *Service) SendTestWebhook(cfg *WebhookConfig) error {
	if _, err := ValidateAndResolveWebhookURL(cfg); err != nil {
		return err
	}
	dummy := &db.ApprovalRequest{
		ID:                "test-approval-0001",
		AgentName:         "demo-agent",
		TargetType:        "mysql",
		TargetName:        "prod-demo-db",
		ActionType:        "mysql_query",
		NormalizedPayload: "UPDATE orders SET status = 'test' WHERE id = 1",
		Reason:            "Webhook 连通性测试消息",
		ExpiresAt:         time.Now().Add(s.ttl),
	}
	return s.sendWebhook(cfg, dummy)
}

func (s *Service) notifyPending(req *db.ApprovalRequest) {
	cfg, err := s.GetWebhookConfig()
	if err != nil {
		log.Printf("[WARN] load webhook config failed: %v", err)
		return
	}
	if !cfg.Enabled {
		return
	}
	if err := s.sendWebhook(cfg, req); err != nil {
		log.Printf("[WARN] send approval webhook failed (provider=%s approval=%s): %v", cfg.Provider, req.ID, err)
	}
}

func sanitizeWebhookError(provider, targetURL, secret string, err error) error {
	if err == nil {
		return nil
	}
	reason := "网络连接失败"
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		inner := urlErr.Err
		if urlErr.Timeout() {
			reason = "请求超时"
		} else if dnsErr := (*net.DNSError)(nil); errors.As(inner, &dnsErr) {
			reason = "DNS 解析失败"
		} else if strings.Contains(strings.ToLower(inner.Error()), "tls") || strings.Contains(strings.ToLower(inner.Error()), "certificate") {
			reason = "TLS 握手/证书校验失败"
		} else if strings.Contains(strings.ToLower(inner.Error()), "connection refused") {
			reason = "连接被拒绝"
		}
		return fmt.Errorf("Webhook (%s) 投递失败: %s", provider, reason)
	}
	clean := crypto.RedactSecrets(err.Error(), secret, targetURL)
	if targetURL != "" {
		clean = strings.ReplaceAll(clean, targetURL, "[REDACTED_URL]")
	}
	if u, parseErr := url.Parse(targetURL); parseErr == nil && u.RequestURI() != "" && u.RequestURI() != "/" {
		clean = strings.ReplaceAll(clean, u.RequestURI(), "[REDACTED_PATH]")
	}
	clean, _ = crypto.TruncateString(clean, 300)
	return fmt.Errorf("Webhook (%s) 投递失败: %s", provider, clean)
}

func (s *Service) sendWebhook(cfg *WebhookConfig, req *db.ApprovalRequest) error {
	targetURL, err := ValidateAndResolveWebhookURL(cfg)
	if err != nil {
		return err
	}
	summary := fmt.Sprintf(
		"[AI Gateway 待审批]\nAgent: %s\n目标: %s (%s)\n指令: %s\n理由: %s\n过期时间: %s",
		req.AgentName, req.TargetName, req.ActionType,
		req.NormalizedPayload, req.Reason,
		req.ExpiresAt.Format("2006-01-02 15:04:05"),
	)
	if cfg.PublicURL != "" {
		summary += "\n处理地址: " + strings.TrimRight(cfg.PublicURL, "/") + "/approvals"
	}

	provider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	var payload any
	switch provider {
	case "feishu":
		payload = map[string]any{
			"msg_type": "text",
			"content":  map[string]string{"text": summary},
		}
	case "dingtalk":
		payload = map[string]any{
			"msgtype": "text",
			"text":    map[string]string{"content": summary},
		}
	case "telegram":
		payload = map[string]any{
			"chat_id": cfg.ChatID,
			"text":    summary,
		}
	case "bark":
		payload = map[string]any{
			"title": "AI Gateway 待审批",
			"body":  fmt.Sprintf("%s -> %s: %s", req.AgentName, req.TargetName, req.NormalizedPayload),
		}
	default:
		payload = map[string]any{
			"event":       "approval_pending",
			"approval_id": req.ID,
			"agent":       req.AgentName,
			"target":      req.TargetName,
			"target_type": req.TargetType,
			"action_type": req.ActionType,
			"command":     req.NormalizedPayload,
			"reason":      req.Reason,
			"expires_at":  req.ExpiresAt.Format(time.RFC3339),
			"text":        summary,
		}
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	httpReq, err := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return sanitizeWebhookError(provider, targetURL, cfg.Secret, err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		return sanitizeWebhookError(provider, targetURL, cfg.Secret, err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		snippet := crypto.RedactSecrets(strings.TrimSpace(string(respBody)), cfg.Secret, targetURL)
		snippet, _ = crypto.TruncateString(snippet, 300)
		return fmt.Errorf("Webhook (%s) 返回 HTTP %d: %s", provider, resp.StatusCode, snippet)
	}
	if err := checkWebhookBusinessResponse(provider, respBody); err != nil {
		return sanitizeWebhookError(provider, targetURL, cfg.Secret, err)
	}
	return nil
}

func checkWebhookBusinessResponse(provider string, respBody []byte) error {
	trimmed := strings.TrimSpace(string(respBody))
	switch provider {
	case "feishu":
		if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
			return errors.New("飞书返回非 JSON 响应")
		}
		var r struct {
			Code       *int   `json:"code"`
			StatusCode *int   `json:"StatusCode"`
			Msg        string `json:"msg"`
		}
		if err := json.Unmarshal(respBody, &r); err != nil {
			return errors.New("飞书响应 JSON 解析失败")
		}
		if r.Code == nil && r.StatusCode == nil {
			return errors.New("飞书响应缺少状态码字段")
		}
		if (r.Code != nil && *r.Code != 0) || (r.StatusCode != nil && *r.StatusCode != 0) {
			return fmt.Errorf("飞书返回业务错误: %s", trimmed)
		}
	case "dingtalk":
		if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
			return errors.New("钉钉返回非 JSON 响应")
		}
		var r struct {
			ErrCode *int   `json:"errcode"`
			ErrMsg  string `json:"errmsg"`
		}
		if err := json.Unmarshal(respBody, &r); err != nil {
			return errors.New("钉钉响应 JSON 解析失败")
		}
		if r.ErrCode == nil {
			return errors.New("钉钉响应缺少 errcode 字段")
		}
		if *r.ErrCode != 0 {
			return fmt.Errorf("钉钉返回业务错误 (%d): %s", *r.ErrCode, r.ErrMsg)
		}
	case "telegram":
		if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
			return errors.New("Telegram 返回非 JSON 响应")
		}
		var r struct {
			OK          *bool  `json:"ok"`
			Description string `json:"description"`
		}
		if err := json.Unmarshal(respBody, &r); err != nil {
			return errors.New("Telegram 响应 JSON 解析失败")
		}
		if r.OK == nil {
			return errors.New("Telegram 响应缺少 ok 字段")
		}
		if !*r.OK {
			return fmt.Errorf("Telegram 返回业务错误: %s", r.Description)
		}
	case "bark":
		if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
			return errors.New("Bark 返回非 JSON 响应")
		}
		var r struct {
			Code    *int   `json:"code"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(respBody, &r); err != nil {
			return errors.New("Bark 响应 JSON 解析失败")
		}
		if r.Code == nil {
			return errors.New("Bark 响应缺少 code 字段")
		}
		if *r.Code != 0 && *r.Code != 200 {
			return fmt.Errorf("Bark 返回业务错误 (%d): %s", *r.Code, r.Message)
		}
	}
	return nil
}
