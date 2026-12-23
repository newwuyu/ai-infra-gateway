package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/executor"
	"ai-infra-gateway/internal/policy"
)

// Current selections are frozen on the server. An empty list explicitly
// requests a new snapshot. Dynamic selections are always server-derived.
func (s *Server) resolveDatabaseRules(ctx context.Context, inst *db.MySQLInstance, raw, previous string) (string, error) {
	r, err := policy.ParseMySQLRules(raw)
	if err != nil {
		return "", err
	}
	if r.DatabaseMode != policy.DatabaseCurrent && r.DatabaseMode != policy.DatabaseDynamic {
		if _, err = r.Databases(inst.DefaultDB, false); err != nil {
			return "", err
		}
		return raw, nil
	}
	var old policy.MySQLRules
	if previous != "" {
		old, _ = policy.ParseMySQLRules(previous)
	}
	// Never accept a client-provided scope that violates the instance ceiling.
	if len(r.AllowedDatabases) > 0 {
		if _, err = r.Databases(inst.DefaultDB, false); err != nil {
			return "", err
		}
	}
	// A modified nonempty snapshot must never silently broaden on a normal save.
	if r.DatabaseMode == policy.DatabaseCurrent && len(r.AllowedDatabases) > 0 && old.DatabaseMode == policy.DatabaseCurrent {
		for _, name := range r.AllowedDatabases {
			if !slices.Contains(old.AllowedDatabases, name) {
				return "", errors.New("当前库清单已变化，请重新全选或切换到指定数据库")
			}
		}
		return raw, nil
	}
	sec, rawSec, err := executor.DecryptMySQLAdminSecret(s.cipher, inst)
	if err != nil {
		return "", errors.New("无法解密数据库发现凭证")
	}
	defer crypto.ZeroBytes(rawSec)
	visible, err := s.mysqlDatabases(ctx, inst, sec.AdminPassword)
	if err != nil {
		return "", errors.New("读取 MySQL 数据库列表失败，未变更授权")
	}
	var prior []string
	if old.DatabaseMode == r.DatabaseMode {
		prior = old.AllowedDatabases
	}
	r, err = r.ExpandDatabases(inst.DefaultDB, visible, prior)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(r)
	return string(b), err
}

// RunDatabaseSync refreshes enabled dynamic policies on startup and every minute.
// Never grant *.*. Only the resolved list is passed to the native grant code.
func (s *Server) RunDatabaseSync(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		s.refreshDynamicPolicies(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) refreshDynamicPolicies(ctx context.Context) {
	var rows []db.Policy
	if err := s.gdb.Select("id", "agent_id", "target_id", "rules_json").Where("target_type = ? AND enabled = ?", "mysql", true).Find(&rows).Error; err != nil {
		log.Printf("[MySQL] 读取动态授权失败: %v", err)
		return
	}
	for _, p := range rows {
		if ctx.Err() != nil {
			return
		}
		r, err := policy.ParseMySQLRules(p.RulesJSON)
		if err != nil || r.DatabaseMode != policy.DatabaseDynamic {
			continue
		}
		if err := s.refreshDynamicPolicy(ctx, p); err != nil {
			log.Printf("[MySQL] 策略 %s 动态授权同步失败: %v", p.ID, err)
		}
	}
}

func (s *Server) refreshDynamicPolicy(ctx context.Context, initial db.Policy) error {
	var pre db.MySQLInstance
	if err := s.gdb.First(&pre, "id = ?", initial.TargetID).Error; err != nil {
		return err
	}
	unlock := s.lockKeys("agent:"+initial.AgentID, "mysql:"+initial.TargetID, mysqlServerKey(pre.Host, pre.Port))
	defer unlock()
	var inst db.MySQLInstance
	if err := s.gdb.First(&inst, "id = ?", initial.TargetID).Error; err != nil {
		return err
	}
	if !inst.Ready || inst.ConfigVersion != pre.ConfigVersion || s.gw.Held("policy:"+initial.ID) {
		return nil
	}
	var p db.Policy
	if err := s.gdb.First(&p, "id = ?", initial.ID).Error; err != nil {
		return err
	}
	if !p.Enabled || p.RulesJSON != initial.RulesJSON || p.TargetID != inst.ID || p.AgentID != initial.AgentID {
		return nil
	}
	rules, err := policy.ParseMySQLRules(p.RulesJSON)
	if err != nil || rules.DatabaseMode != policy.DatabaseDynamic {
		return err
	}
	next, err := s.resolveDatabaseRules(ctx, &inst, p.RulesJSON, p.RulesJSON)
	if err != nil {
		return err
	}
	expanded, err := policy.ParseMySQLRules(next)
	if err != nil || slices.Equal(rules.AllowedDatabases, expanded.AllowedDatabases) {
		return err
	}
	ro, rw := s.policyProvisionedUsers(&p)
	if p.ProvisionedSecretEnc == "" || (ro == "" && rw == "") {
		return errors.New("无法核实原账号")
	}
	guard, err := s.gw.Guard("policy:" + p.ID)
	if err != nil {
		return err
	}
	defer guard.Close()
	enc, meta, ro, rw, pass, _, msg := s.syncAndEncryptPolicyMySQL(ctx, &inst, p.ID, next, &p)
	if msg == "" {
		updates := map[string]any{"rules_json": next, "provisioned_secret_enc": enc, "provisioned_meta": meta}
		if err = s.commitPolicyUpdate(guard, p, updates, true, false, &mysqlCleanup{}); err == nil {
			s.clearStalePendingCleanups(&inst, p.ID, ro, rw)
			return nil
		}
		msg = "保存动态授权失败"
	}
	result := s.compensateMySQLPolicyChange(&inst, pass, p, true, ro, rw, "dynamic_sync_failed")
	return fmt.Errorf("%s %s", msg, result.Note)
}
