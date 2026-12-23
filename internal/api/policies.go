package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/executor"
	"ai-infra-gateway/internal/policy"
	"ai-infra-gateway/internal/provision"
	"ai-infra-gateway/internal/service"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func usersOverlap(aRO, aRW, bRO, bRW string) bool {
	eq := func(x, y string) bool {
		x = strings.TrimSpace(x)
		y = strings.TrimSpace(y)
		return x != "" && y != "" && strings.EqualFold(x, y)
	}
	return eq(aRO, bRO) || eq(aRO, bRW) || eq(aRW, bRO) || eq(aRW, bRW)
}

func (s *Server) policyProvisionedUsers(pol *db.Policy) (roUser, rwUser string) {
	if pol == nil || pol.ProvisionedSecretEnc == "" {
		return "", ""
	}
	sec, raw, err := executor.DecryptPolicyMySQLSecret(s.cipher, pol)
	if err != nil {
		return "", ""
	}
	defer crypto.ZeroBytes(raw)
	if !provision.ValidPolicyUsers(pol.ID, sec.ROUser, sec.RWUser) {
		return "", ""
	}
	return sec.ROUser, sec.RWUser
}

func extractFailedUsers(fallbackRO, fallbackRW string, dropErr error) (roUser, rwUser string) {
	defRO, defRW := strings.TrimSpace(fallbackRO), strings.TrimSpace(fallbackRW)
	var mde *provision.MySQLDropError
	if errors.As(dropErr, &mde) {
		if mde.FailedRO {
			roUser = strings.TrimSpace(mde.ROUser)
			if roUser == "" {
				roUser = defRO
			}
		}
		if mde.FailedRW {
			rwUser = strings.TrimSpace(mde.RWUser)
			if rwUser == "" {
				rwUser = defRW
			}
		}
		if roUser == "" && rwUser == "" {
			return defRO, defRW
		}
		return roUser, rwUser
	}
	// #25: Preserve exact original scope on plain connection/non-MySQLDropError failures.
	return defRO, defRW
}

func appendNonEmpty(dst []string, vals ...string) []string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			dst = append(dst, v)
		}
	}
	return dst
}

func (s *Server) dropMySQLPolicyOrUsers(ctx context.Context, inst *db.MySQLInstance, adminPass, policyID, roUser, rwUser string) error {
	if !provision.ValidPolicyUsers(policyID, roUser, rwUser) {
		return errors.New("无法核实清理账号所属策略或代次")
	}
	if s.mysqlDropper != nil {
		return s.mysqlDropper(ctx, inst, adminPass, policyID)
	}
	users := appendNonEmpty(nil, roUser, rwUser)
	return s.mysqlUserDropper(ctx, inst, adminPass, users)
}

func (s *Server) clearStalePendingCleanups(inst *db.MySQLInstance, policyID, newRO, newRW string) {
	if inst == nil || strings.TrimSpace(policyID) == "" {
		return
	}
	// #47: Only clear stale cleanup rows on (host, port) whose usernames actually overlap the newly active generation.
	var rows []db.PendingMySQLCleanup
	if err := s.gdb.Where("policy_id = ? AND LOWER(host) = LOWER(?) AND port = ?",
		policyID, inst.Host, inst.Port).Find(&rows).Error; err != nil {
		log.Printf("[WARN] clearStalePendingCleanups query failed (policy=%s): %v", policyID, err)
		return
	}
	for _, r := range rows {
		if !usersOverlap(r.ROUser, r.RWUser, newRO, newRW) {
			continue
		}
		if err := s.gdb.Delete(&db.PendingMySQLCleanup{}, "id = ?", r.ID).Error; err != nil {
			log.Printf("[WARN] clearStalePendingCleanups delete failed (id=%s): %v", r.ID, err)
		}
	}
}

func (s *Server) recordPendingMySQLCleanup(inst *db.MySQLInstance, adminPass, policyID, lastErr, roUser, rwUser string) error {
	return s.recordPendingMySQLCleanupTx(s.gdb, inst, adminPass, policyID, lastErr, roUser, rwUser)
}

func (s *Server) recordPendingMySQLCleanupTx(tx *gorm.DB, inst *db.MySQLInstance, adminPass, policyID, lastErr, roUser, rwUser string) error {
	if inst == nil || strings.TrimSpace(adminPass) == "" || strings.TrimSpace(policyID) == "" {
		return errors.New("缺少持久化清理任务所需的实例或凭证信息")
	}
	roUser, rwUser = strings.TrimSpace(roUser), strings.TrimSpace(rwUser)
	if !provision.ValidPolicyUsers(policyID, roUser, rwUser) {
		return errors.New("缺少已核实的 MySQL 账号名，不能登记清理任务")
	}
	var candidates []db.PendingMySQLCleanup
	if err := tx.Where("policy_id = ? AND LOWER(host) = LOWER(?) AND port = ?", policyID, inst.Host, inst.Port).Find(&candidates).Error; err != nil {
		return fmt.Errorf("查询现有待清理记录失败: %w", err)
	}
	var existing *db.PendingMySQLCleanup
	for i := range candidates {
		if provision.ValidPolicyUsers(policyID, candidates[i].ROUser, candidates[i].RWUser) &&
			usersOverlap(candidates[i].ROUser, candidates[i].RWUser, roUser, rwUser) {
			// Only a retry of this task can confirm that its other role was removed.
			if roUser == "" {
				roUser = candidates[i].ROUser
			}
			if rwUser == "" {
				rwUser = candidates[i].RWUser
			}
			existing = &candidates[i]
			break
		}
	}
	secJSON, mErr := json.Marshal(db.MySQLAdminSecret{AdminPassword: adminPass})
	if mErr != nil {
		log.Printf("[WARN] recordPendingMySQLCleanup marshal failed (policy=%s): %v", policyID, mErr)
		return fmt.Errorf("序列化清理凭证失败: %w", mErr)
	}
	defer crypto.ZeroBytes(secJSON)
	now := time.Now()
	cleanErr := crypto.RedactSecrets(lastErr, adminPass)

	if existing != nil {
		enc, eErr := s.cipher.Encrypt(secJSON, "mysql_cleanup:"+existing.ID)
		if eErr != nil {
			log.Printf("[WARN] recordPendingMySQLCleanup encrypt failed (policy=%s): %v", policyID, eErr)
			return fmt.Errorf("加密清理凭证失败: %w", eErr)
		}
		res := tx.Model(&db.PendingMySQLCleanup{}).Where("id = ?", existing.ID).Updates(map[string]any{
			"instance_id":   inst.ID,
			"instance_name": inst.Name,
			"default_db":    inst.DefaultDB,
			"admin_user":    inst.AdminUser,
			"secret_enc":    enc,
			"ro_user":       roUser,
			"rw_user":       rwUser,
			"last_error":    cleanErr,
			"updated_at":    now,
		})
		if res.Error != nil {
			log.Printf("[WARN] update PendingMySQLCleanup failed (id=%s): %v", existing.ID, res.Error)
			return fmt.Errorf("更新待清理队列失败: %w", res.Error)
		}
		if res.RowsAffected > 0 {
			return nil
		}
		// Concurrent dismiss removed existing row -> fall through and insert a fresh record (#25).
	}

	id := uuid.NewString()
	enc, eErr := s.cipher.Encrypt(secJSON, "mysql_cleanup:"+id)
	if eErr != nil {
		log.Printf("[WARN] recordPendingMySQLCleanup encrypt failed (policy=%s): %v", policyID, eErr)
		return fmt.Errorf("加密清理凭证失败: %w", eErr)
	}
	row := db.PendingMySQLCleanup{
		ID:           id,
		InstanceID:   inst.ID,
		InstanceName: inst.Name,
		Host:         inst.Host,
		Port:         inst.Port,
		AdminUser:    inst.AdminUser,
		DefaultDB:    inst.DefaultDB,
		SecretEnc:    enc,
		PolicyID:     policyID,
		ROUser:       roUser,
		RWUser:       rwUser,
		LastError:    cleanErr,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if cErr := tx.Create(&row).Error; cErr != nil {
		log.Printf("[WARN] create PendingMySQLCleanup failed (policy=%s): %v", policyID, cErr)
		return fmt.Errorf("写入待清理队列失败: %w", cErr)
	}
	return nil
}

func (s *Server) listPendingMySQLCleanups(c *gin.Context) {
	var items []db.PendingMySQLCleanup
	if err := s.gdb.Order("created_at DESC").Find(&items).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询待清理 MySQL 账号列表失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) retryPendingMySQLCleanup(c *gin.Context) {
	id := c.Param("id")
	var pre db.PendingMySQLCleanup
	if err := s.gdb.First(&pre, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "待清理记录不存在"})
		return
	}
	lockKeys := []string{mysqlServerKey(pre.Host, pre.Port)}
	if pre.InstanceID != "" {
		lockKeys = append(lockKeys, "mysql:"+pre.InstanceID)
	}
	unlock := s.lockKeys(lockKeys...)
	defer unlock()

	var row db.PendingMySQLCleanup
	if err := s.gdb.First(&row, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "待清理记录不存在"})
		return
	}
	if !provision.ValidPolicyUsers(row.PolicyID, row.ROUser, row.RWUser) {
		c.JSON(http.StatusConflict, gin.H{"error": "无法核实待清理账号所属策略或代次，请人工核查"})
		return
	}
	// Verify ownership across aliases before touching the remote accounts.
	var activePol db.Policy
	polErr := s.gdb.First(&activePol, "id = ? AND target_type = 'mysql'", row.PolicyID).Error
	if polErr != nil && !errors.Is(polErr, gorm.ErrRecordNotFound) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "核对清理任务关联策略状态失败，已中止删除: " + polErr.Error()})
		return
	}
	if polErr == nil && (activePol.Enabled || activePol.ProvisionedSecretEnc != "" || activePol.ProvisionedMeta != "") {
		activeRO, activeRW := s.policyProvisionedUsers(&activePol)
		if activeRO == "" && activeRW == "" {
			c.JSON(http.StatusConflict, gin.H{"error": "无法核实当前授权账号，已暂停清理"})
			return
		}
		if usersOverlap(row.ROUser, row.RWUser, activeRO, activeRW) {
			c.JSON(http.StatusConflict, gin.H{
				"error": fmt.Sprintf("该清理任务包含关联策略正在使用的账号（%s / %s），已阻止跨地址/同服误删；若确认无需清理请点击「标记已清理」", activeRO, activeRW),
			})
			return
		}
		var curInst db.MySQLInstance
		iErr := s.gdb.First(&curInst, "id = ?", activePol.TargetID).Error
		if iErr != nil {
			if !errors.Is(iErr, gorm.ErrRecordNotFound) {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "核对关联 MySQL 实例失败，已中止删除: " + iErr.Error()})
				return
			}
			// Instance row missing while policy still claims enabled/provisioned -> refuse blind drop.
			c.JSON(http.StatusConflict, gin.H{"error": "关联策略仍处于启用/已授权状态，但实例记录异常，已阻止自动删除以免误删在用账号"})
			return
		}
	}
	raw, err := s.cipher.Decrypt(row.SecretEnc, "mysql_cleanup:"+row.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "解密清理凭证失败"})
		return
	}
	defer crypto.ZeroBytes(raw)
	var sec db.MySQLAdminSecret
	if err := json.Unmarshal(raw, &sec); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "解析清理凭证失败"})
		return
	}
	target := &db.MySQLInstance{
		ID:        row.InstanceID,
		Name:      row.InstanceName,
		Host:      row.Host,
		Port:      row.Port,
		AdminUser: row.AdminUser,
		DefaultDB: row.DefaultDB,
	}
	if dropErr := s.dropMySQLPolicyOrUsers(c.Request.Context(), target, sec.AdminPassword, row.PolicyID, row.ROUser, row.RWUser); dropErr != nil {
		cleanErr := crypto.RedactSecrets(dropErr.Error(), sec.AdminPassword)
		nextRO, nextRW := extractFailedUsers(row.ROUser, row.RWUser, dropErr)
		res := s.gdb.Model(&db.PendingMySQLCleanup{}).Where("id = ?", row.ID).Updates(map[string]any{
			"ro_user":    nextRO,
			"rw_user":    nextRW,
			"last_error": cleanErr,
			"updated_at": time.Now(),
		})
		if res.Error != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("重试清理失败且更新待清理记录失败（请手工核查 %s/%s）: %s | DB错误: %v", nextRO, nextRW, cleanErr, res.Error)})
			return
		}
		if res.RowsAffected == 0 {
			c.JSON(http.StatusConflict, gin.H{"error": fmt.Sprintf("重试清理远端账号仍失败（%s），且该待清理记录已被并发移除", cleanErr)})
			return
		}
		c.JSON(http.StatusBadGateway, gin.H{"error": "重试清理远端 MySQL 账号仍失败: " + cleanErr})
		return
	}
	cleaned := appendNonEmpty(nil, row.ROUser, row.RWUser)
	if dErr := s.gdb.Delete(&db.PendingMySQLCleanup{}, "id = ?", row.ID).Error; dErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("远端账号 %s 已清理，但移除待清理记录失败（可点击「标记已清理」）: %v", strings.Join(cleaned, " / "), dErr)})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": fmt.Sprintf("已清理远端账号 %s", strings.Join(cleaned, " / "))})
}

func (s *Server) dismissPendingMySQLCleanup(c *gin.Context) {
	id := c.Param("id")
	var pre db.PendingMySQLCleanup
	if err := s.gdb.First(&pre, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "待清理记录不存在"})
		return
	}
	unlock := s.lockKeys(mysqlServerKey(pre.Host, pre.Port))
	defer unlock()
	tx := s.gdb.Delete(&db.PendingMySQLCleanup{}, "id = ?", id)
	if tx.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "移除待清理记录失败"})
		return
	}
	if tx.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "待清理记录不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "已标记为已清理"})
}

func (s *Server) dropMySQLPoliciesWithRecord(ctx context.Context, inst *db.MySQLInstance, adminPass string, pols []db.Policy) ([]string, []string, bool) {
	var orphanUsers []string
	var errMsgs []string
	persistedAll := true
	for _, p := range pols {
		if p.TargetType != "mysql" {
			continue
		}
		roUser, rwUser := s.policyProvisionedUsers(&p)
		if roUser == "" && rwUser == "" {
			if p.Enabled || p.ProvisionedSecretEnc != "" || p.ProvisionedMeta != "" {
				persistedAll = false
				errMsgs = append(errMsgs, fmt.Sprintf("策略 %s 无法核实授权账号，请人工核查", p.ID))
			}
			continue
		}
		if dropErr := s.dropMySQLPolicyOrUsers(ctx, inst, adminPass, p.ID, roUser, rwUser); dropErr != nil {
			failRO, failRW := extractFailedUsers(roUser, rwUser, dropErr)
			orphanUsers = appendNonEmpty(orphanUsers, failRO, failRW)
			errMsgs = append(errMsgs, fmt.Sprintf("实例 %s 清理账号失败: %v", inst.Name, dropErr))
			if recErr := s.recordPendingMySQLCleanup(inst, adminPass, p.ID, dropErr.Error(), failRO, failRW); recErr != nil {
				persistedAll = false
				errMsgs = append(errMsgs, fmt.Sprintf("写入待清理队列失败（%s）: %v", strings.Join(appendNonEmpty(nil, failRO, failRW), "/"), recErr))
			}
		}
	}
	return orphanUsers, errMsgs, persistedAll
}

type mysqlCompResult struct {
	Note             string
	RestoreFailed    bool
	PolicyDisabled   bool
	PolicyDisableErr string
	PersistFailed    bool
}

type droppedMySQLPolicy struct {
	Policy    db.Policy
	Inst      db.MySQLInstance
	AdminPass string
}

func (s *Server) writePolicyRecoveryAudit(pol db.Policy, reason, status string) {
	entry := db.AuditLog{
		ID:            uuid.NewString(),
		TraceID:       uuid.NewString(),
		AgentID:       pol.AgentID,
		TargetType:    pol.TargetType,
		TargetID:      pol.TargetID,
		ActionType:    "policy_recovery",
		RawInput:      pol.ID,
		Decision:      "deny",
		RuleHit:       "mysql.grant_recovery",
		ExecStatus:    "error",
		ResultSummary: reason + " | " + status,
		CreatedAt:     time.Now(),
	}
	if err := s.gdb.Create(&entry).Error; err != nil {
		log.Printf("[WARN] writePolicyRecoveryAudit failed (policy=%s): %v", pol.ID, err)
	}
}

// disablePolicyAfterBrokenGrants disables the policy and expires pending approvals,
// falling back to a standalone policy UPDATE if the approval-expiration step fails.
// It verifies whether policy disabling actually committed and writes an AuditLog recovery record (#05).
func (s *Server) disablePolicyAfterBrokenGrants(pol db.Policy, reason string, cleanupTracked bool) (bool, error) {
	// Only discard the last copy of the usernames after confirmed deletion or
	// durable transfer to the cleanup queue.
	disableUpdates := map[string]any{"enabled": false}
	if cleanupTracked {
		disableUpdates["provisioned_secret_enc"] = ""
		disableUpdates["provisioned_meta"] = ""
	}
	var disabled bool
	txErr := s.gdb.Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&db.Policy{}).Where("id = ?", pol.ID).Updates(disableUpdates)
		if res.Error != nil {
			return res.Error
		}
		if err := tx.Model(&db.ApprovalRequest{}).
			Where("agent_id = ? AND target_type = ? AND target_id = ? AND status IN ?", pol.AgentID, pol.TargetType, pol.TargetID, []string{"pending", "approved"}).
			Updates(map[string]any{
				"status":  "expired",
				"comment": reason,
			}).Error; err != nil {
			return err
		}
		return nil
	})
	if txErr == nil {
		disabled = true
	} else {
		// Fallback: never let an approval-table error leave a broken policy enabled.
		fbRes := s.gdb.Model(&db.Policy{}).Where("id = ?", pol.ID).Updates(disableUpdates)
		if fbRes.Error == nil {
			if fbRes.RowsAffected > 0 {
				disabled = true
			} else {
				var checkPol db.Policy
				cErr := s.gdb.First(&checkPol, "id = ?", pol.ID).Error
				if errors.Is(cErr, gorm.ErrRecordNotFound) || (cErr == nil && !checkPol.Enabled) {
					disabled = true
				}
			}
		}
		if !disabled {
			s.gw.Hold("policy:" + pol.ID)
			statusMsg := fmt.Sprintf("策略自动暂停失败: tx=%v; fallback=%v", txErr, fbRes.Error)
			s.writePolicyRecoveryAudit(pol, reason, statusMsg)
			return false, fmt.Errorf("tx=%w; fallback=%v", txErr, fbRes.Error)
		}
	}
	statusMsg := "策略已暂停"
	if txErr != nil {
		statusMsg = fmt.Sprintf("策略已通过降级更新暂停（作废审批失败: %v）", txErr)
	}
	s.writePolicyRecoveryAudit(pol, reason, statusMsg)
	return disabled, txErr
}

// compensateMySQLPolicyChange handles rollback/cleanup for both upsertPolicy and updatePolicy (#05/#06).
func (s *Server) compensateMySQLPolicyChange(inst *db.MySQLInstance, adminPass string, pol db.Policy, wasProvisioned bool, roUser, rwUser, reason string) mysqlCompResult {
	if inst == nil || strings.TrimSpace(adminPass) == "" {
		return mysqlCompResult{}
	}
	rbCtx, rbCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer rbCancel()
	if wasProvisioned {
		// A failed local commit may have an ambiguous outcome. Never recreate
		// accounts from a snapshot that no longer owns this grant.
		var current db.Policy
		err := s.gdb.First(&current, "id = ? AND agent_id = ? AND target_id = ?", pol.ID, pol.AgentID, inst.ID).Error
		if errors.Is(err, gorm.ErrRecordNotFound) || (err == nil && (!current.Enabled || current.ProvisionedSecretEnc != pol.ProvisionedSecretEnc)) {
			return mysqlCompResult{Note: "原授权已撤销或变更，已跳过恢复"}
		}
		var target db.MySQLInstance
		if err == nil {
			err = s.gdb.First(&target, "id = ?", inst.ID).Error
		}
		if err != nil || target.ConfigVersion != inst.ConfigVersion || target.Host != inst.Host || target.Port != inst.Port || target.DefaultDB != inst.DefaultDB {
			s.gw.Hold("policy:" + pol.ID)
			result := mysqlCompResult{RestoreFailed: true, Note: "无法核实原授权归属，已暂停调度，请核查账号"}
			// The old credential still tracks old roles. Newly created roles
			// have no other local owner if the policy write rolled back.
			oldRO, oldRW := s.policyProvisionedUsers(&pol)
			if roUser == oldRO {
				roUser = ""
			}
			if rwUser == oldRW {
				rwUser = ""
			}
			if roUser != "" || rwUser != "" {
				if qErr := s.recordPendingMySQLCleanup(inst, adminPass, pol.ID, reason, roUser, rwUser); qErr != nil {
					result.PersistFailed = true
					result.Note += "，登记待清理账号失败，请手工核对 " + strings.Join(appendNonEmpty(nil, roUser, rwUser), "/")
				}
			}
			return result
		}
		if rErr := s.restorePreviousMySQLGrants(rbCtx, inst, adminPass, &pol); rErr != nil {
			// A failed restore can recreate a role removed by the new policy.
			oldRO, oldRW := s.policyProvisionedUsers(&pol)
			if roUser == "" {
				roUser = oldRO
			}
			if rwUser == "" {
				rwUser = oldRW
			}
			queueErr := s.recordPendingMySQLCleanup(inst, adminPass, pol.ID, reason+": "+rErr.Error(), roUser, rwUser)
			disabled, dErr := s.disablePolicyAfterBrokenGrants(pol, "MySQL 权限同步或回收后恢复失败，尝试暂停授权", queueErr == nil)
			res := mysqlCompResult{
				RestoreFailed:  true,
				PolicyDisabled: disabled,
			}
			if disabled {
				res.Note = "自动恢复原 MySQL 权限也失败，已暂停该策略以防权限状态不一致: " + rErr.Error()
			} else {
				res.PolicyDisableErr = dErr.Error()
				res.Note = fmt.Sprintf("自动恢复原 MySQL 权限失败且自动暂停策略也失败（请立即手工禁用并核查）: restore=%v | disable=%v", rErr, dErr)
			}
			if queueErr != nil {
				res.PersistFailed = true
				res.Note += fmt.Sprintf("；登记清理失败，请核查账号 %s：%v", strings.Join(appendNonEmpty(nil, roUser, rwUser), "/"), queueErr)
			}
			return res
		}
		return mysqlCompResult{Note: "已自动恢复原 MySQL 账号权限"}
	}
	// A missing commit acknowledgement is not proof that a new grant rolled
	// back. Re-read ownership before undoing either creation or reactivation.
	var owner db.Policy
	ownerErr := s.gdb.First(&owner, "id = ?", pol.ID).Error
	var dErr error
	switch {
	case ownerErr != nil && !errors.Is(ownerErr, gorm.ErrRecordNotFound):
		dErr = errors.New("无法核实提交结果，已推迟清理")
	case ownerErr == nil && owner.Enabled:
		activeRO, activeRW := s.policyProvisionedUsers(&owner)
		if activeRO == "" && activeRW == "" {
			s.gw.Hold("policy:" + owner.ID)
			dErr = errors.New("无法核实当前账号，已暂停调度")
		} else if usersOverlap(activeRO, activeRW, roUser, rwUser) {
			return mysqlCompResult{Note: "账号已由生效中的策略使用，已跳过清理，请刷新核对"}
		}
	}
	if dErr == nil {
		dErr = s.dropMySQLPolicyOrUsers(rbCtx, inst, adminPass, pol.ID, roUser, rwUser)
	}
	if dErr != nil {
		failRO, failRW := extractFailedUsers(roUser, rwUser, dErr)
		if recErr := s.recordPendingMySQLCleanup(inst, adminPass, pol.ID, reason+": "+dErr.Error(), failRO, failRW); recErr != nil {
			return mysqlCompResult{
				Note:          fmt.Sprintf("补偿清理失败且入队失败（请手工删除 %s）: %v", strings.Join(appendNonEmpty(nil, failRO, failRW), "/"), recErr),
				PersistFailed: true,
			}
		}
		return mysqlCompResult{Note: "补偿清理失败，已加入待清理队列"}
	}
	return mysqlCompResult{}
}

func (s *Server) compensateDroppedMySQLPolicies(dropped []droppedMySQLPolicy, reason string) (note string, restoreFailed bool, allDisabled bool) {
	if len(dropped) == 0 {
		return "", false, true
	}
	var notes []string
	allDisabled = true
	for _, dp := range dropped {
		if dp.Policy.ProvisionedSecretEnc == "" {
			continue
		}
		comp := s.compensateMySQLPolicyChange(&dp.Inst, dp.AdminPass, dp.Policy, true, "", "", reason)
		if comp.RestoreFailed {
			restoreFailed = true
			if !comp.PolicyDisabled {
				allDisabled = false
			}
		}
		if comp.Note != "" {
			notes = append(notes, fmt.Sprintf("策略 %s：%s", dp.Policy.ID, comp.Note))
		}
	}
	return strings.Join(notes, "；"), restoreFailed, allDisabled
}

func applyCompFields(resp gin.H, comp mysqlCompResult) {
	if comp.RestoreFailed {
		resp["restore_failed"] = true
		resp["policy_disabled"] = comp.PolicyDisabled
		if !comp.PolicyDisabled && comp.PolicyDisableErr != "" {
			resp["policy_disable_error"] = comp.PolicyDisableErr
		}
	}
	if comp.PersistFailed {
		resp["cleanup_persist_failed"] = true
	}
}

// Check all account identities before a batch can erase any local evidence.
// A disabled, never-provisioned policy has no remote users to clean.
func (s *Server) guardMySQLPolicies(c *gin.Context, policies ...db.Policy) *service.AccessGuard {
	var keys []string
	for i := range policies {
		p := &policies[i]
		if p.TargetType != "mysql" {
			continue
		}
		keys = append(keys, "policy:"+p.ID)
		if !p.Enabled && p.ProvisionedSecretEnc == "" && p.ProvisionedMeta == "" {
			continue
		}
		ro, rw := s.policyProvisionedUsers(p)
		if ro == "" && rw == "" {
			c.JSON(http.StatusConflict, gin.H{"error": fmt.Sprintf("策略 %s 的账号身份无法核实，已保留原记录，请先修复凭据", p.ID)})
			return nil
		}
	}
	guard, err := s.gw.Guard(keys...)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "无法保存操作前的调度暂停状态，已取消远端变更"})
		return nil
	}
	return guard
}

type pendingCleanup struct {
	inst                                db.MySQLInstance
	adminPass, policyID, reason, ro, rw string
}

type mysqlCleanup struct {
	orphans, warnings []string
	persistFailed     bool
	dropped           []droppedMySQLPolicy
	pending           []pendingCleanup
}

// Remote calls finish before the local transaction starts. A forced change
// reports individual queue failures, but a rollback must undo all queue writes.
func (s *Server) persistCleanups(tx *gorm.DB, result *mysqlCleanup) {
	for _, p := range result.pending {
		if err := s.recordPendingMySQLCleanupTx(tx, &p.inst, p.adminPass, p.policyID, p.reason, p.ro, p.rw); err != nil {
			result.persistFailed = true
			result.warnings = append(result.warnings, fmt.Sprintf("写入待清理队列失败（%s）: %v", strings.Join(appendNonEmpty(nil, p.ro, p.rw), "/"), err))
		}
	}
}

func (s *Server) cleanupMySQLPolicies(ctx context.Context, pols []db.Policy, force bool) mysqlCleanup {
	var result mysqlCleanup
	for _, p := range pols {
		if p.TargetType != "mysql" {
			continue
		}
		roUser, rwUser := s.policyProvisionedUsers(&p)
		if roUser == "" && rwUser == "" {
			if p.Enabled || p.ProvisionedSecretEnc != "" || p.ProvisionedMeta != "" {
				result.persistFailed = true
				result.warnings = append(result.warnings, fmt.Sprintf("策略 %s 无法核实授权账号，请人工核查", p.ID))
			}
			continue
		}
		var inst db.MySQLInstance
		if err := s.gdb.First(&inst, "id = ?", p.TargetID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				if p.ProvisionedSecretEnc != "" {
					result.persistFailed = true
					result.orphans = appendNonEmpty(result.orphans, roUser, rwUser)
					result.warnings = append(result.warnings, fmt.Sprintf("目标 MySQL 实例 %s 记录已缺失，无法自动回收策略账号 %s / %s", p.TargetID, roUser, rwUser))
				}
				continue
			}
			result.persistFailed = true
			result.orphans = appendNonEmpty(result.orphans, roUser, rwUser)
			result.warnings = append(result.warnings, fmt.Sprintf("查询实例 %s 失败: %v", p.TargetID, err))
			continue
		}
		adminSec, rawA, decErr := executor.DecryptMySQLAdminSecret(s.cipher, &inst)
		if decErr != nil {
			result.persistFailed = true
			result.orphans = appendNonEmpty(result.orphans, roUser, rwUser)
			result.warnings = append(result.warnings, fmt.Sprintf("实例 %s 解密管理凭证失败: %v", inst.Name, decErr))
			continue
		}
		adminPassCopy := adminSec.AdminPassword
		crypto.ZeroBytes(rawA)
		dropErr := s.dropMySQLPolicyOrUsers(ctx, &inst, adminPassCopy, p.ID, roUser, rwUser)
		if dropErr == nil {
			result.dropped = append(result.dropped, droppedMySQLPolicy{
				Policy:    p,
				Inst:      inst,
				AdminPass: adminPassCopy,
			})
			continue
		}
		failRO, failRW := extractFailedUsers(roUser, rwUser, dropErr)
		result.orphans = appendNonEmpty(result.orphans, failRO, failRW)
		result.warnings = append(result.warnings, fmt.Sprintf("实例 %s 清理账号失败: %v", inst.Name, dropErr))
		var mde *provision.MySQLDropError
		partial := roUser != "" && rwUser != "" && errors.As(dropErr, &mde) && mde.FailedRO != mde.FailedRW
		if force {
			if partial {
				result.dropped = append(result.dropped, droppedMySQLPolicy{Policy: p, Inst: inst, AdminPass: adminPassCopy})
			}
			result.pending = append(result.pending, pendingCleanup{
				inst: inst, adminPass: adminPassCopy, policyID: p.ID, reason: dropErr.Error(), ro: failRO, rw: failRW,
			})
		} else {
			if partial && p.Enabled && p.ProvisionedSecretEnc != "" {
				comp := s.compensateMySQLPolicyChange(&inst, adminPassCopy, p, true, roUser, rwUser, "partial_drop_failed")
				if comp.Note != "" {
					result.warnings = append(result.warnings, comp.Note)
				}
				if comp.PersistFailed {
					result.persistFailed = true
				}
			}
		}
	}
	// #06: In multi-policy non-force cleanup, if any policy failed after earlier ones were already dropped,
	// pause the already-dropped policies locally so DB state never pretends their accounts still exist.
	if !force && len(result.warnings) > 0 && len(result.dropped) > 0 {
		for _, dp := range result.dropped {
			if _, err := s.disablePolicyAfterBrokenGrants(dp.Policy, "批量回收中断，该策略远端 MySQL 账号已删除，尝试暂停授权", true); err != nil {
				result.warnings = append(result.warnings, fmt.Sprintf("策略 %s 暂停失败，已阻止调度: %v", dp.Policy.ID, err))
			}
		}
	}
	return result
}

func (s *Server) restorePreviousMySQLGrants(ctx context.Context, inst *db.MySQLInstance, adminPass string, existing *db.Policy) error {
	if existing == nil || existing.ProvisionedSecretEnc == "" || strings.TrimSpace(adminPass) == "" {
		return nil
	}
	prevRules, err := policy.ParseMySQLRules(existing.RulesJSON)
	if err != nil {
		return fmt.Errorf("解析原策略规则失败: %w", err)
	}
	prevProv, rawPrev, err := executor.DecryptPolicyMySQLSecret(s.cipher, existing)
	if err != nil {
		return fmt.Errorf("解密原专属账号凭证失败: %w", err)
	}
	defer crypto.ZeroBytes(rawPrev)
	if _, err := s.mysqlSyncer(ctx, inst, adminPass, existing.ID, prevRules, prevProv); err != nil {
		return err
	}
	return nil
}

func (s *Server) syncAndEncryptPolicyMySQL(ctx context.Context, inst *db.MySQLInstance, polID, normRules string, existing *db.Policy) (provEnc, provMeta, roUser, rwUser, adminPass string, statusCode int, errMsg string) {
	mysqlRules, err := policy.ParseMySQLRules(normRules)
	if err != nil {
		return "", "", "", "", "", http.StatusBadRequest, "解析 MySQL 策略规则失败: " + err.Error()
	}
	if _, err := mysqlRules.Databases(inst.DefaultDB, false); err != nil {
		return "", "", "", "", "", http.StatusBadRequest, "数据库或表权限校验失败: " + err.Error()
	}
	adminSec, rawAdmin, err := executor.DecryptMySQLAdminSecret(s.cipher, inst)
	if err != nil {
		return "", "", "", "", "", http.StatusInternalServerError, "解密 MySQL 管理凭证失败"
	}
	adminPass = adminSec.AdminPassword
	defer crypto.ZeroBytes(rawAdmin)

	var existingProv *db.MySQLProvisionedSecret
	if existing != nil && existing.ProvisionedSecretEnc != "" {
		ep, rawEP, decErr := executor.DecryptPolicyMySQLSecret(s.cipher, existing)
		if decErr != nil {
			return "", "", "", "", "", http.StatusInternalServerError, "解密已有专属 MySQL 账号凭证失败: " + decErr.Error()
		}
		existingProv = ep
		defer crypto.ZeroBytes(rawEP)
	}

	// The recovery plan also includes old roles. It cannot tell us if the
	// proposed grant itself would produce an empty credential.
	if !provision.HasMySQLPrivileges(mysqlRules) {
		return "", "", "", "", "", http.StatusBadRequest, "启用策略至少需要一项允许或需审批的操作。若要撤销全部权限，请禁用策略"
	}
	plan := provision.PlanMySQLUsers(polID, mysqlRules, existingProv)
	if existingProv == nil {
		existingProv = plan
	}
	roUser, rwUser = plan.ROUser, plan.RWUser
	if roUser == "" && rwUser == "" {
		return "", "", "", "", "", http.StatusBadRequest, "没有可核实的 MySQL 授权账号"
	}
	synced, err := s.mysqlSyncer(ctx, inst, adminPass, polID, mysqlRules, existingProv)
	if err != nil {
		return "", "", roUser, rwUser, adminPass, http.StatusBadRequest, "同步 MySQL 专属最小权限账号失败: " + err.Error()
	}
	sb, err := json.Marshal(synced)
	if err != nil {
		return "", "", roUser, rwUser, adminPass, http.StatusInternalServerError, "序列化专属 MySQL 账号失败: " + err.Error()
	}
	defer crypto.ZeroBytes(sb)
	enc, err := s.cipher.Encrypt(sb, "policy:"+polID)
	if err != nil {
		return "", "", roUser, rwUser, adminPass, http.StatusInternalServerError, "加密专属 MySQL 账号失败: " + err.Error()
	}
	mb, err := json.Marshal(db.MySQLProvisionedMeta{
		ROUser:   synced.ROUser,
		RWUser:   synced.RWUser,
		SyncedAt: time.Now().Format(time.RFC3339),
	})
	if err != nil {
		return "", "", roUser, rwUser, adminPass, http.StatusInternalServerError, "序列化专属 MySQL 账号元数据失败: " + err.Error()
	}
	return enc, string(mb), synced.ROUser, synced.RWUser, adminPass, http.StatusOK, ""
}

func (s *Server) listPolicies(c *gin.Context) {
	agentID := strings.TrimSpace(c.Query("agent_id"))
	q := s.gdb.Order("created_at DESC")
	if agentID != "" {
		q = q.Where("agent_id = ?", agentID)
	}
	var items []db.Policy
	if err := q.Find(&items).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询策略失败"})
		return
	}
	ruleErrors := map[string]string{}
	for i := range items {
		if items[i].TargetType == "mysql" && s.gw.Held("policy:"+items[i].ID) {
			items[i].DispatchHeld = true
		}
		norm, err := policy.NormalizePolicyRulesJSON(items[i].TargetType, items[i].RulesJSON)
		if err != nil {
			ruleErrors[items[i].ID] = err.Error()
			continue
		}
		items[i].RulesJSON = norm
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "rule_errors": ruleErrors})
}

func (s *Server) listPolicyPresets(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"mysql_ro":          policy.DefaultMySQLRORules(),
		"mysql_rw_approval": policy.DefaultMySQLRWApprovalRules(),
		"ssh_template":      policy.DefaultSSHTemplateRules(),
		"ssh_restricted":    policy.DefaultSSHRestrictedRules(),
	})
}

// Both policy endpoints commit approval expiry, failed cleanup tasks and
// the scheduling decision together. No remote operations run in this transaction.
func (s *Server) commitPolicyUpdate(guard *service.AccessGuard, pol db.Policy, updates map[string]any, enabled, held bool, cleanup *mysqlCleanup) error {
	return guard.Commit(enabled || len(cleanup.warnings) == 0, func(tx *gorm.DB) error {
		res := tx.Model(&db.Policy{}).Where("id = ?", pol.ID).Updates(updates)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return gorm.ErrRecordNotFound
		}
		scopeChanged := false
		if raw, ok := updates["rules_json"].(string); ok && pol.TargetType == "mysql" && raw != pol.RulesJSON {
			before, _ := policy.ParseMySQLRules(pol.RulesJSON)
			after, _ := policy.ParseMySQLRules(raw)
			scopeChanged = before.DatabaseMode != after.DatabaseMode || !slices.Equal(before.AllowedDatabases, after.AllowedDatabases)
		}
		if !enabled || !pol.Enabled || held || scopeChanged {
			if err := tx.Model(&db.ApprovalRequest{}).
				Where("agent_id = ? AND target_type = ? AND target_id = ? AND status IN ?", pol.AgentID, pol.TargetType, pol.TargetID, []string{"pending", "approved"}).
				Updates(map[string]any{"status": "expired", "comment": "策略授权状态已变更，原审批作废"}).Error; err != nil {
				return err
			}
		}
		s.persistCleanups(tx, cleanup)
		return nil
	})
}

func (s *Server) upsertPolicy(c *gin.Context) {
	var body struct {
		AgentID    string `json:"agent_id" binding:"required"`
		TargetType string `json:"target_type" binding:"required"` // ssh | mysql
		TargetID   string `json:"target_id" binding:"required"`
		Enabled    *bool  `json:"enabled"`
		Preset     string `json:"preset"`
		RulesJSON  string `json:"rules_json"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请选择 Agent、目标类型与目标实例"})
		return
	}
	tType := strings.ToLower(strings.TrimSpace(body.TargetType))
	if tType != "ssh" && tType != "mysql" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "target_type 必须是 ssh 或 mysql"})
		return
	}

	// Serialize policy mutations with Agent deletion, Target edits/deletions, and same-server cleanup retries (sorted order).
	lockList := []string{"agent:" + body.AgentID, tType + ":" + body.TargetID}
	var preHost string
	var prePort int
	if tType == "mysql" {
		var preM db.MySQLInstance
		if err := s.gdb.First(&preM, "id = ?", body.TargetID).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "MySQL 实例不存在"})
			return
		}
		preHost, prePort = preM.Host, preM.Port
		lockList = append(lockList, mysqlServerKey(preHost, prePort))
	}
	unlock := s.lockKeys(lockList...)
	defer unlock()

	var agent db.Agent
	if err := s.gdb.First(&agent, "id = ?", body.AgentID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "指定的 Agent 不存在或已被删除"})
		return
	}

	var mysqlInst *db.MySQLInstance
	if tType == "ssh" {
		var host db.SSHHost
		if err := s.gdb.First(&host, "id = ?", body.TargetID).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "SSH 主机不存在"})
			return
		}
		if !host.Ready || s.gw.Held("ssh:"+host.ID) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "该 SSH 主机尚未通过 Landlock 纳管检测，禁止绑定权限策略"})
			return
		}
	} else {
		var m db.MySQLInstance
		if err := s.gdb.First(&m, "id = ?", body.TargetID).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "MySQL 实例不存在"})
			return
		}
		if m.Host != preHost || m.Port != prePort {
			c.JSON(http.StatusConflict, gin.H{"error": "MySQL 实例地址已变更，请重试"})
			return
		}
		if !m.Ready {
			c.JSON(http.StatusBadRequest, gin.H{"error": "该 MySQL 实例尚未通过建号/授权纳管检测，禁止绑定权限策略"})
			return
		}
		mysqlInst = &m
	}

	preset := strings.TrimSpace(body.Preset)
	if preset == "" {
		if tType == "mysql" {
			preset = policy.PresetMySQLRO
		} else {
			preset = policy.PresetSSHRestricted
		}
	}
	rulesJSON := strings.TrimSpace(body.RulesJSON)
	if rulesJSON == "" {
		rulesJSON = policy.DefaultRulesJSON(preset)
	}
	norm, err := policy.NormalizePolicyRulesJSON(tType, rulesJSON)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "策略规则校验失败: " + err.Error()})
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}

	var existing db.Policy
	err = s.gdb.First(&existing, "agent_id = ? AND target_type = ? AND target_id = ?", body.AgentID, tType, body.TargetID).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取现有策略失败"})
		return
	}
	isNew := err != nil
	polID := existing.ID
	if isNew {
		polID = uuid.NewString()
	}

	if mysqlInst != nil && enabled {
		norm, err = s.resolveDatabaseRules(c.Request.Context(), mysqlInst, norm, existing.RulesJSON)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}

	// For MySQL policies: only provision active native accounts when enabled == true.
	// Disabled policies must not hold active database privileges.
	provEnc := existing.ProvisionedSecretEnc
	provMeta := existing.ProvisionedMeta
	syncedAdminPass := ""
	syncedRO, syncedRW := "", ""
	if !isNew && tType == "mysql" {
		syncedRO, syncedRW = s.policyProvisionedUsers(&existing)
	}
	wasProvisioned := !isNew && existing.Enabled && existing.ProvisionedSecretEnc != ""
	held := !isNew && tType == "mysql" && s.gw.Held("policy:"+polID)
	guard := s.guardMySQLPolicies(c, existing)
	if guard == nil {
		return
	}
	defer guard.Close()
	var cleanup mysqlCleanup
	if tType == "mysql" && mysqlInst != nil {
		if enabled {
			var exPtr *db.Policy
			if !isNew {
				exPtr = &existing
			}
			var code int
			var syncErr string
			provEnc, provMeta, syncedRO, syncedRW, syncedAdminPass, code, syncErr = s.syncAndEncryptPolicyMySQL(c.Request.Context(), mysqlInst, polID, norm, exPtr)
			if syncErr != "" {
				comp := s.compensateMySQLPolicyChange(mysqlInst, syncedAdminPass, db.Policy{
					ID: polID, AgentID: body.AgentID, TargetType: tType, TargetID: body.TargetID,
					RulesJSON: existing.RulesJSON, ProvisionedSecretEnc: existing.ProvisionedSecretEnc,
					ProvisionedMeta: existing.ProvisionedMeta,
				}, wasProvisioned, syncedRO, syncedRW, "sync_failed")
				if comp.Note != "" {
					syncErr = syncErr + "（" + comp.Note + "）"
				}
				resp := gin.H{"error": syncErr}
				if comp.RestoreFailed {
					code = http.StatusInternalServerError
				}
				applyCompFields(resp, comp)
				c.JSON(code, resp)
				return
			}
		} else {
			if !isNew && existing.ProvisionedSecretEnc != "" {
				force := c.Query("force") == "true"
				cleanup = s.cleanupMySQLPolicies(c.Request.Context(), []db.Policy{existing}, force)
				if len(cleanup.warnings) > 0 && !force {
					c.JSON(http.StatusConflict, gin.H{
						"error":          "禁用策略时清理远端 MySQL 专属账号失败：" + strings.Join(cleanup.warnings, "；"),
						"force_required": true,
						"orphan_users":   cleanup.orphans,
					})
					return
				}
				if len(cleanup.dropped) > 0 {
					syncedAdminPass = cleanup.dropped[0].AdminPass
				}
			}
			provEnc = ""
			provMeta = ""
		}
	}

	if !isNew {
		updates := map[string]any{
			"enabled":                enabled,
			"preset":                 preset,
			"rules_json":             norm,
			"provisioned_secret_enc": provEnc,
			"provisioned_meta":       provMeta,
		}
		if err := s.commitPolicyUpdate(guard, existing, updates, enabled, held, &cleanup); err != nil {
			comp := s.compensateMySQLPolicyChange(mysqlInst, syncedAdminPass, existing, wasProvisioned, syncedRO, syncedRW, "local_update_failed")
			if errors.Is(err, gorm.ErrRecordNotFound) {
				msg := "策略不存在或已被并发删除"
				if comp.Note != "" {
					msg += "（" + comp.Note + "）"
				}
				resp := gin.H{"error": msg}
				applyCompFields(resp, comp)
				c.JSON(http.StatusNotFound, resp)
				return
			}
			msg := "更新策略失败"
			if tType == "mysql" {
				if enabled {
					msg = "远端账号已同步，但保存策略或解除调度暂停失败，请核查后重试"
				} else {
					msg = "本地禁用或解除调度暂停失败，请核查远端账号状态"
				}
				if comp.Note != "" {
					msg += "（" + comp.Note + "）"
				}
			}
			resp := gin.H{"error": msg}
			applyCompFields(resp, comp)
			c.JSON(http.StatusInternalServerError, resp)
			return
		}
		if tType == "mysql" && mysqlInst != nil && enabled {
			s.clearStalePendingCleanups(mysqlInst, existing.ID, syncedRO, syncedRW)
		}
		_ = s.gdb.First(&existing, "id = ?", existing.ID).Error
		resp := gin.H{"item": existing}
		if len(cleanup.warnings) > 0 {
			resp["cleanup_warnings"] = cleanup.warnings
			resp["orphan_users"] = cleanup.orphans
			if cleanup.persistFailed {
				resp["cleanup_persist_failed"] = true
			}
		}
		c.JSON(http.StatusOK, resp)
		return
	}

	now := time.Now()
	// Re-check Agent and Target existence/readiness inside the write transaction to guard against concurrent deletion/change.
	var missingErr string
	if err := s.gdb.Transaction(func(tx *gorm.DB) error {
		var checkAgent db.Agent
		if err := tx.First(&checkAgent, "id = ?", body.AgentID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				missingErr = "指定的 Agent 不存在或已被删除"
			}
			return err
		}
		if tType == "ssh" {
			var h db.SSHHost
			if err := tx.First(&h, "id = ?", body.TargetID).Error; err != nil || !h.Ready {
				missingErr = "SSH 主机已变更或不再就绪"
				return gorm.ErrRecordNotFound
			}
		} else {
			var m db.MySQLInstance
			if err := tx.First(&m, "id = ?", body.TargetID).Error; err != nil || !m.Ready || m.DefaultDB != mysqlInst.DefaultDB || m.Host != mysqlInst.Host || m.Port != mysqlInst.Port {
				missingErr = "MySQL 实例已变更或不再就绪"
				return gorm.ErrRecordNotFound
			}
		}
		return tx.Model(&db.Policy{}).Create(map[string]any{
			"id":                     polID,
			"agent_id":               body.AgentID,
			"target_type":            tType,
			"target_id":              body.TargetID,
			"enabled":                enabled,
			"preset":                 preset,
			"rules_json":             norm,
			"provisioned_secret_enc": provEnc,
			"provisioned_meta":       provMeta,
			"created_at":             now,
			"updated_at":             now,
		}).Error
	}); err != nil {
		comp := s.compensateMySQLPolicyChange(mysqlInst, syncedAdminPass, db.Policy{
			ID: polID, AgentID: body.AgentID, TargetType: tType, TargetID: body.TargetID,
		}, false, syncedRO, syncedRW, "local_create_failed")
		resp := gin.H{}
		applyCompFields(resp, comp)
		if missingErr != "" {
			if comp.Note != "" {
				missingErr += "（" + comp.Note + "）"
			}
			resp["error"] = missingErr
			c.JSON(http.StatusConflict, resp)
			return
		}
		msg := "创建策略失败"
		if comp.Note != "" {
			msg += "（" + comp.Note + "）"
		}
		resp["error"] = msg
		c.JSON(http.StatusBadRequest, resp)
		return
	}
	if tType == "mysql" && mysqlInst != nil && enabled {
		s.clearStalePendingCleanups(mysqlInst, polID, syncedRO, syncedRW)
	}
	var pol db.Policy
	if err := s.gdb.First(&pol, "id = ?", polID).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取新创建策略失败"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"item": pol})
}

func (s *Server) updatePolicy(c *gin.Context) {
	id := c.Param("id")
	var initial db.Policy
	if err := s.gdb.First(&initial, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "策略不存在"})
		return
	}
	lockList := []string{"agent:" + initial.AgentID, initial.TargetType + ":" + initial.TargetID}
	if initial.TargetType == "mysql" {
		var preM db.MySQLInstance
		if err := s.gdb.First(&preM, "id = ?", initial.TargetID).Error; err == nil {
			lockList = append(lockList, mysqlServerKey(preM.Host, preM.Port))
		}
	}
	unlock := s.lockKeys(lockList...)
	defer unlock()

	var pol db.Policy
	if err := s.gdb.First(&pol, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "策略不存在"})
		return
	}
	var body struct {
		Enabled   *bool  `json:"enabled"`
		Preset    string `json:"preset"`
		RulesJSON string `json:"rules_json"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数无效"})
		return
	}
	updates := map[string]any{}
	enabling := body.Enabled != nil && *body.Enabled
	nextEnabled := pol.Enabled
	if body.Enabled != nil {
		nextEnabled = *body.Enabled
		updates["enabled"] = *body.Enabled
	}
	if body.Preset != "" {
		updates["preset"] = body.Preset
	}

	if enabling && pol.TargetType == "ssh" {
		var host db.SSHHost
		if err := s.gdb.First(&host, "id = ?", pol.TargetID).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "SSH 主机不存在"})
			return
		}
		if !host.Ready || s.gw.Held("ssh:"+host.ID) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "该 SSH 主机尚未通过 Landlock 纳管检测，禁止启用权限策略"})
			return
		}
	}

	effectiveRules := pol.RulesJSON
	if body.RulesJSON != "" {
		norm, err := policy.NormalizePolicyRulesJSON(pol.TargetType, body.RulesJSON)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "策略规则校验失败: " + err.Error()})
			return
		}
		updates["rules_json"] = norm
		effectiveRules = norm
	}

	var syncedInst *db.MySQLInstance
	syncedAdminPass := ""
	syncedRO, syncedRW := "", ""
	if pol.TargetType == "mysql" {
		syncedRO, syncedRW = s.policyProvisionedUsers(&pol)
	}
	wasProvisioned := pol.Enabled && pol.ProvisionedSecretEnc != ""
	held := pol.TargetType == "mysql" && s.gw.Held("policy:"+id)
	guard := s.guardMySQLPolicies(c, pol)
	if guard == nil {
		return
	}
	defer guard.Close()
	var cleanup mysqlCleanup
	if pol.TargetType == "mysql" {
		if !nextEnabled {
			if pol.ProvisionedSecretEnc != "" {
				force := c.Query("force") == "true"
				cleanup = s.cleanupMySQLPolicies(c.Request.Context(), []db.Policy{pol}, force)
				if len(cleanup.warnings) > 0 && !force {
					c.JSON(http.StatusConflict, gin.H{
						"error":          "禁用策略时清理远端 MySQL 专属账号失败：" + strings.Join(cleanup.warnings, "；"),
						"force_required": true,
						"orphan_users":   cleanup.orphans,
					})
					return
				}
				if len(cleanup.dropped) > 0 {
					instCopy := cleanup.dropped[0].Inst
					syncedInst = &instCopy
					syncedAdminPass = cleanup.dropped[0].AdminPass
				}
				updates["provisioned_secret_enc"] = ""
				updates["provisioned_meta"] = ""
			}
		} else if !pol.Enabled || held || body.RulesJSON != "" || pol.ProvisionedSecretEnc == "" {
			var inst db.MySQLInstance
			if err := s.gdb.First(&inst, "id = ?", pol.TargetID).Error; err != nil {
				c.JSON(http.StatusNotFound, gin.H{"error": "MySQL 实例不存在"})
				return
			}
			if !inst.Ready {
				c.JSON(http.StatusBadRequest, gin.H{"error": "该 MySQL 实例尚未通过建号/授权纳管检测，禁止同步或启用权限策略"})
				return
			}
			resolved, resolveErr := s.resolveDatabaseRules(c.Request.Context(), &inst, effectiveRules, pol.RulesJSON)
			if resolveErr != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": resolveErr.Error()})
				return
			}
			effectiveRules = resolved
			updates["rules_json"] = resolved
			syncedInst = &inst
			var provEnc, provMeta, syncErr string
			var code int
			provEnc, provMeta, syncedRO, syncedRW, syncedAdminPass, code, syncErr = s.syncAndEncryptPolicyMySQL(c.Request.Context(), &inst, pol.ID, effectiveRules, &pol)
			if syncErr != "" {
				comp := s.compensateMySQLPolicyChange(syncedInst, syncedAdminPass, pol, wasProvisioned, syncedRO, syncedRW, "update_sync_failed")
				if comp.Note != "" {
					syncErr = syncErr + "（" + comp.Note + "）"
				}
				resp := gin.H{"error": syncErr}
				if comp.RestoreFailed {
					code = http.StatusInternalServerError
				}
				applyCompFields(resp, comp)
				c.JSON(code, resp)
				return
			}
			updates["provisioned_secret_enc"] = provEnc
			updates["provisioned_meta"] = provMeta
		}
	}

	if err := s.commitPolicyUpdate(guard, pol, updates, nextEnabled, held, &cleanup); err != nil {
		comp := s.compensateMySQLPolicyChange(syncedInst, syncedAdminPass, pol, wasProvisioned, syncedRO, syncedRW, "update_local_failed")
		if errors.Is(err, gorm.ErrRecordNotFound) {
			msg := "策略不存在或已被并发删除"
			if comp.Note != "" {
				msg += "（" + comp.Note + "）"
			}
			resp := gin.H{"error": msg}
			applyCompFields(resp, comp)
			c.JSON(http.StatusNotFound, resp)
			return
		}
		msg := "更新策略失败"
		if _, synced := updates["provisioned_secret_enc"]; synced {
			if nextEnabled {
				msg = "远端账号已同步，但保存策略或解除调度暂停失败，请核查后重试"
			} else {
				msg = "本地禁用或解除调度暂停失败，请核查远端账号状态"
			}
			if comp.Note != "" {
				msg += "（" + comp.Note + "）"
			}
		}
		resp := gin.H{"error": msg}
		applyCompFields(resp, comp)
		c.JSON(http.StatusInternalServerError, resp)
		return
	}
	if pol.TargetType == "mysql" && syncedInst != nil && nextEnabled {
		s.clearStalePendingCleanups(syncedInst, pol.ID, syncedRO, syncedRW)
	}
	_ = s.gdb.First(&pol, "id = ?", id).Error
	resp := gin.H{"item": pol}
	if len(cleanup.warnings) > 0 {
		resp["cleanup_warnings"] = cleanup.warnings
		resp["orphan_users"] = cleanup.orphans
		if cleanup.persistFailed {
			resp["cleanup_persist_failed"] = true
		}
	}
	c.JSON(http.StatusOK, resp)
}

func (s *Server) deletePolicy(c *gin.Context) {
	id := c.Param("id")
	var initial db.Policy
	if err := s.gdb.First(&initial, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "策略不存在"})
		return
	}
	lockList := []string{"agent:" + initial.AgentID, initial.TargetType + ":" + initial.TargetID}
	if initial.TargetType == "mysql" {
		var preM db.MySQLInstance
		if err := s.gdb.First(&preM, "id = ?", initial.TargetID).Error; err == nil {
			lockList = append(lockList, mysqlServerKey(preM.Host, preM.Port))
		}
	}
	unlock := s.lockKeys(lockList...)
	defer unlock()

	var pol db.Policy
	if err := s.gdb.First(&pol, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "策略不存在"})
		return
	}
	s.deleteWithPolicies(c, []db.Policy{pol}, "解绑策略", "delete_policy_local_failed", func(tx *gorm.DB) error {
		if err := tx.Delete(&db.Policy{}, "id = ?", id).Error; err != nil {
			return err
		}
		return tx.Model(&db.ApprovalRequest{}).
			Where("agent_id = ? AND target_type = ? AND target_id = ? AND status IN ?", pol.AgentID, pol.TargetType, pol.TargetID, []string{"pending", "approved"}).
			Updates(map[string]any{"status": "expired", "comment": "策略已解绑，原审批作废"}).Error
	})
}

// All deletion endpoints share the same order: remote cleanup, atomic local
// deletion and enqueue, then (only on rollback) restore the affected accounts.
func (s *Server) deleteWithPolicies(c *gin.Context, pols []db.Policy, action, reason string, remove func(*gorm.DB) error) {
	guard := s.guardMySQLPolicies(c, pols...)
	if guard == nil {
		return
	}
	defer guard.Close()
	force := c.Query("force") == "true"
	result := s.cleanupMySQLPolicies(c.Request.Context(), pols, force)
	if len(result.warnings) > 0 && !force {
		c.JSON(http.StatusConflict, gin.H{
			"error":          "清理远端 MySQL 专属账号失败，已阻止" + action + "：" + strings.Join(result.warnings, "；"),
			"force_required": true, "orphan_users": result.orphans,
		})
		return
	}
	if err := guard.Commit(true, func(tx *gorm.DB) error {
		if err := remove(tx); err != nil {
			return err
		}
		s.persistCleanups(tx, &result)
		return nil
	}); err != nil {
		msg := action + "失败，本地变更或清除调度暂停状态未完成"
		resp := gin.H{}
		if note, failed, disabled := s.compensateDroppedMySQLPolicies(result.dropped, reason); note != "" {
			msg += "（" + note + "）"
			if failed {
				resp["restore_failed"] = true
				resp["policy_disabled"] = disabled
			}
		}
		resp["error"] = msg
		c.JSON(http.StatusInternalServerError, resp)
		return
	}
	resp := gin.H{"message": action + "成功"}
	if len(result.warnings) > 0 {
		if result.persistFailed {
			resp["message"] = fmt.Sprintf("%s已提交，但远端清理和入队未全部成功，请立即手工核对账号: %s", action, strings.Join(result.orphans, ", "))
			resp["cleanup_persist_failed"] = true
			resp["orphan_users"] = result.orphans
		} else {
			resp["message"] = action + "已提交，未清理的远端账号已加入待清理队列"
		}
	}
	c.JSON(http.StatusOK, resp)
}

func (s *Server) dryRunPolicy(c *gin.Context) {
	var body service.DryRunInput
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数无效"})
		return
	}
	if strings.EqualFold(strings.TrimSpace(body.TargetType), "mysql") && body.TargetID != "" && body.RulesJSON != "" {
		var m db.MySQLInstance
		if err := s.gdb.First(&m, "id = ?", body.TargetID).Error; err != nil || !m.Ready {
			c.JSON(http.StatusBadRequest, gin.H{"error": "实例未就绪"})
			return
		}
		var old db.Policy
		if body.AgentID != "" {
			s.gdb.First(&old, "target_type = ? AND agent_id = ? AND target_id = ?", "mysql", body.AgentID, body.TargetID)
		}
		resolved, err := s.resolveDatabaseRules(c.Request.Context(), &m, body.RulesJSON, old.RulesJSON)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		body.RulesJSON = resolved
	}
	res, err := s.gw.DryRun(body)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"result": res})
}
