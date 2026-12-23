package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/landlock"
	"ai-infra-gateway/internal/policy"
	"ai-infra-gateway/internal/provision"
	"ai-infra-gateway/internal/service"
	"gorm.io/gorm"
)

func denyHoldRelease(t *testing.T, s *Server) {
	t.Helper()
	if err := s.gdb.Callback().Delete().Before("gorm:delete").Register("fail_release", func(tx *gorm.DB) {
		if tx.Statement.Schema != nil && tx.Statement.Schema.Name == "AccessHold" {
			tx.AddError(errors.New("mock release failure"))
		}
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSSHReleaseBeforeSuccess(t *testing.T) {
	for _, action := range []string{"provision", "check-runner", "delete"} {
		t.Run(action, func(t *testing.T) {
			s, h, token := setupTestServer(t)
			w := doJSON(h, "POST", "/api/v1/admin/ssh-hosts", token, map[string]any{
				"name": "test", "host": "mock.invalid", "admin_user": "admin", "secret": map[string]string{"admin_password": "mock"},
			})
			var saved struct{ Item db.SSHHost }
			if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &saved) != nil {
				t.Fatal(w.Code)
			}
			id := saved.Item.ID
			key := "ssh:" + id
			path := "/api/v1/admin/ssh-hosts/" + id
			if action == "delete" {
				s.gw.Hold(key)
				if w = doJSON(h, "DELETE", path, token, nil); w.Code != 200 || s.gw.Held(key) {
					t.Fatal("hold left behind", w.Code)
				}
				return
			}
			if err := s.gdb.Model(&db.SSHHost{}).Where("id=?", id).Updates(map[string]any{"ready": true, "host_key_fp": "mock", "landlock_abi": 3}).Error; err != nil {
				t.Fatal(err)
			}
			s.sshRunnerChecker = func(context.Context, *db.SSHHost, *db.SSHHostSecret) (*landlock.CheckResult, error) {
				return &landlock.CheckResult{Supported: true, ABIVersion: 3, Version: landlock.RunnerVersion}, nil
			}
			s.sshProvisioner = func(context.Context, *db.SSHHost, *db.SSHHostSecret, func(string) ([]byte, error)) (*provision.SSHProvisionResult, error) {
				return &provision.SSHProvisionResult{LandlockABI: 3, RunnerVersion: landlock.RunnerVersion, ExecUser: saved.Item.ExecUser, RunnerPath: saved.Item.RunnerPath}, nil
			}
			denyHoldRelease(t, s)
			w = doJSON(h, "POST", path+"/"+action, token, nil)
			if w.Code != 500 || !s.gw.Held(key) {
				t.Fatalf("expected failed release and blocked SSH, got %d", w.Code)
			}
			s.gdb.Callback().Delete().Remove("fail_release")
			if w = doJSON(h, "POST", path+"/check-runner", token, nil); w.Code != 200 || !s.gw.Held(key) {
				t.Fatal("check released prior hold")
			}
			if w = doJSON(h, "POST", path+"/provision", token, nil); w.Code != 200 || s.gw.Held(key) {
				t.Fatal("failed to resume after provision")
			}
		})
	}
}

func TestSSHFailedDemotionBlocksUntilProvision(t *testing.T) {
	s, h, token := setupTestServer(t)
	w := doJSON(h, "POST", "/api/v1/admin/ssh-hosts", token, map[string]any{
		"name": "test", "host": "mock.invalid", "admin_user": "admin", "secret": map[string]string{"admin_password": "fake"},
	})
	var saved struct{ Item db.SSHHost }
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &saved) != nil {
		t.Fatal(w.Code)
	}
	id := saved.Item.ID
	if err := s.gdb.Model(&db.SSHHost{}).Where("id = ?", id).Updates(map[string]any{"ready": true, "host_key_fp": "mock", "landlock_abi": 3}).Error; err != nil {
		t.Fatal(err)
	}
	s.sshRunnerChecker = func(context.Context, *db.SSHHost, *db.SSHHostSecret) (*landlock.CheckResult, error) {
		return nil, provision.ErrExecUserSecurityFailed
	}
	const fail = "fail_host_demotion"
	if err := s.gdb.Callback().Update().Before("gorm:update").Register(fail, func(tx *gorm.DB) {
		if tx.Statement.Schema != nil && tx.Statement.Schema.Name == "SSHHost" {
			tx.AddError(errors.New("write failed"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	endpoint := "/api/v1/admin/ssh-hosts/" + id
	w = doJSON(h, "POST", endpoint+"/check-runner", token, nil)
	s.gdb.Callback().Update().Remove(fail)
	restarted := service.NewGateway(s.gdb, s.cipher, s.approval)
	if w.Code != 500 || !restarted.Held("ssh:"+id) {
		t.Fatalf("failed check not blocked: %d", w.Code)
	}
	s.sshProvisioner = func(context.Context, *db.SSHHost, *db.SSHHostSecret, func(string) ([]byte, error)) (*provision.SSHProvisionResult, error) {
		return &provision.SSHProvisionResult{LandlockABI: 3, RunnerVersion: "1.0.0", ExecUser: saved.Item.ExecUser, RunnerPath: saved.Item.RunnerPath}, nil
	}
	w = doJSON(h, "POST", endpoint+"/provision", token, nil)
	if w.Code != 200 || s.gw.Held("ssh:"+id) || restarted.Held("ssh:"+id) {
		t.Fatal("successful reprovision did not clear block")
	}
}

func TestMySQLRecovery(t *testing.T) {
	const base = "/api/v1/admin/"
	type body = map[string]any
	setup := func(t *testing.T) (*Server, http.Handler, string, body) {
		t.Helper()
		s, h, token := setupTestServer(t)
		create := func(resource string, payload body) string {
			t.Helper()
			w := doJSON(h, "POST", base+resource, token, payload)
			var result struct{ Item struct{ ID string } }
			if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Item.ID == "" {
				t.Fatal(resource, w.Code)
			}
			return result.Item.ID
		}
		a := create("agents", body{"name": "owner"})
		m := create("mysql-instances", body{"name": "instance", "host": "db.invalid", "admin_user": "admin", "port": 3306, "default_db": "demo", "secret": body{"admin_password": "mock"}})
		if err := s.gdb.Model(&db.MySQLInstance{}).Where("id=?", m).Update("ready", true).Error; err != nil {
			t.Fatal(err)
		}
		s.mysqlSyncer = func(_ context.Context, _ *db.MySQLInstance, _, _ string, _ policy.MySQLRules, plan *db.MySQLProvisionedSecret) (*db.MySQLProvisionedSecret, error) {
			if plan == nil || plan.ROUser == "" || plan.RWUser == "" {
				return nil, errors.New("missing generation")
			}
			return &db.MySQLProvisionedSecret{ROUser: plan.ROUser, ROPass: "mock", RWUser: plan.RWUser, RWPass: "mock"}, nil
		}
		return s, h, token, body{"agent_id": a, "target_id": m, "target_type": "mysql", "rules_json": `{"allowed_databases":["demo"],"allowed_statements":["SELECT","UPDATE"]}`}
	}
	t.Run("database selection required before provisioning", func(t *testing.T) {
		s, h, token, payload := setup(t)
		for _, scope := range []string{"demo,other", ""} {
			if err := s.gdb.Model(&db.MySQLInstance{}).Where("id=?", payload["target_id"]).Update("default_db", scope).Error; err != nil {
				t.Fatal(err)
			}
			payload["rules_json"] = `{"allowed_statements":["SELECT"]}`
			if w := doJSON(h, "POST", base+"policies", token, payload); w.Code != 400 {
				t.Fatal(w.Code, w.Body.String())
			}
		}
		payload["rules_json"] = `{"allowed_databases":["demo","other"],"allowed_statements":["SELECT","UPDATE"]}`
		if w := doJSON(h, "POST", base+"policies", token, payload); w.Code != 201 {
			t.Fatal(w.Code, w.Body.String())
		}
	})
	existingPolicy := func(t *testing.T) (*Server, http.Handler, string, db.Policy, db.MySQLInstance) {
		t.Helper()
		s, h, token, payload := setup(t)
		w := doJSON(h, "POST", base+"policies", token, payload)
		var p db.Policy
		var inst db.MySQLInstance
		if w.Code != 201 || s.gdb.First(&p).Error != nil || s.gdb.First(&inst, "id=?", p.TargetID).Error != nil {
			t.Fatal("missing fixture policy")
		}
		return s, h, token, p, inst
	}
	t.Run("cannot remove every privilege from a live grant", func(t *testing.T) {
		s, h, token, p, _ := existingPolicy(t)
		calls := 0
		s.mysqlSyncer = func(context.Context, *db.MySQLInstance, string, string, policy.MySQLRules, *db.MySQLProvisionedSecret) (*db.MySQLProvisionedSecret, error) {
			calls++
			return &db.MySQLProvisionedSecret{}, nil
		}
		w := doJSON(h, "PUT", base+"policies/"+p.ID, token, body{"rules_json": `{"allowed_databases":["demo"],"allowed_statements":[],"approval_statements":[]}`})
		var current db.Policy
		if w.Code != 400 || calls != 0 || s.gdb.First(&current, "id=?", p.ID).Error != nil || current.ProvisionedSecretEnc != p.ProvisionedSecretEnc {
			t.Fatalf("empty grant status=%d remote calls=%d", w.Code, calls)
		}
	})
	t.Run("successful restore after failed commit does not remove older queue entries", func(t *testing.T) {
		s, h, token, p, inst := existingPolicy(t)
		ro, rw := s.policyProvisionedUsers(&p)
		if err := s.recordPendingMySQLCleanup(&inst, "mock", p.ID, "previous", ro, rw); err != nil {
			t.Fatal(err)
		}
		s.mysqlUserDropper = func(context.Context, *db.MySQLInstance, string, []string) error { return nil }
		denyHoldRelease(t, s)
		w := doJSON(h, "DELETE", base+"policies/"+p.ID, token, nil)
		var n int64
		if w.Code != 500 || s.gdb.Model(&db.PendingMySQLCleanup{}).Where("policy_id=?", p.ID).Count(&n).Error != nil || n != 1 {
			t.Fatalf("rollback status=%d previous jobs=%d", w.Code, n)
		}
	})
	t.Run("overlapping cleanup must retain unattempted role", func(t *testing.T) {
		s, _, _, p, inst := existingPolicy(t)
		ro, rw := s.policyProvisionedUsers(&p)
		if err := s.recordPendingMySQLCleanup(&inst, "mock", p.ID, "previous", ro, rw); err != nil {
			t.Fatal(err)
		}
		if err := s.recordPendingMySQLCleanup(&inst, "mock", p.ID, "RO only", ro, ""); err != nil {
			t.Fatal(err)
		}
		var n int64
		if err := s.gdb.Model(&db.PendingMySQLCleanup{}).Where("policy_id=? and rw_user=?", p.ID, rw).Count(&n).Error; err != nil || n != 1 {
			t.Fatalf("lost RW cleanup: count=%d err=%v", n, err)
		}
	})
	t.Run("ambiguous creation must not drop a committed account", func(t *testing.T) {
		s, _, _, p, inst := existingPolicy(t)
		ro, rw := s.policyProvisionedUsers(&p)
		s.mysqlUserDropper = func(context.Context, *db.MySQLInstance, string, []string) error {
			t.Fatal("tried to delete live credentials after missing commit acknowledgement")
			return nil
		}
		s.compensateMySQLPolicyChange(&inst, "mock", p, false, ro, rw, "local_create_failed")
		var jobs int64
		if err := s.gdb.Model(&db.PendingMySQLCleanup{}).Count(&jobs).Error; err != nil || jobs != 0 {
			t.Fatal("queued live account", err)
		}
	})
	t.Run("new role tracked if ownership lookup fails", func(t *testing.T) {
		s, _, _, p, inst := existingPolicy(t)
		ro, rw := s.policyProvisionedUsers(&p)
		one, err := s.cipher.Encrypt([]byte(`{"ro_user":"`+ro+`","ro_pass":"mock"}`), "policy:"+p.ID)
		if err != nil {
			t.Fatal(err)
		}
		p.ProvisionedSecretEnc = one
		if err := s.gdb.Model(&p).Update("provisioned_secret_enc", one).Error; err != nil {
			t.Fatal(err)
		}
		const failure = "owner_lookup"
		if err := s.gdb.Callback().Query().Before("gorm:query").Register(failure, func(tx *gorm.DB) {
			if tx.Statement.Schema != nil && tx.Statement.Schema.Name == "Policy" {
				tx.AddError(errors.New("unavailable"))
			}
		}); err != nil {
			t.Fatal(err)
		}
		comp := s.compensateMySQLPolicyChange(&inst, "mock", p, true, ro, rw, "sync_failed")
		s.gdb.Callback().Query().Remove(failure)
		var job db.PendingMySQLCleanup
		if !comp.RestoreFailed || !s.gw.Held("policy:"+p.ID) || s.gdb.First(&job, "policy_id=?", p.ID).Error != nil || job.RWUser != rw || job.ROUser != "" {
			t.Fatal("unconfirmed extra role must be tracked without targeting the original account")
		}
	})
	t.Run("temporary hold must not trip the agent breaker", func(t *testing.T) {
		s, h, token, p, inst := existingPolicy(t)
		var agent db.Agent
		if s.gdb.First(&agent, "id=?", p.AgentID).Error != nil {
			t.Fatal("missing agent")
		}
		agent.MaxConsecutiveDenies = 1
		guard, err := s.gw.Guard("policy:" + p.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer guard.Close()
		w := doJSON(h, "GET", base+"policies", token, nil)
		var listed struct{ Items []db.Policy }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &listed) != nil || len(listed.Items) != 1 || !listed.Items[0].Enabled || !listed.Items[0].DispatchHeld {
			t.Fatal("a hold must not change the configured policy state")
		}
		res, err := s.gw.MySQLSchema(context.Background(), &agent, inst.Name, "sample")
		if err != nil || res.Status != "denied" {
			t.Fatalf("held request not denied: %v", err)
		}
		if err := s.gdb.First(&agent, "id=?", p.AgentID).Error; err != nil || !agent.Enabled || agent.ConsecutiveDenies != 0 {
			t.Fatalf("held request counted as denial: enabled=%v denies=%d", agent.Enabled, agent.ConsecutiveDenies)
		}
	})
	// Verify both the persistent hold and the current process's in-memory state.
	assertHeld := func(t *testing.T, s *Server, key string, want bool) {
		t.Helper()
		restarted := service.NewGateway(s.gdb, s.cipher, s.approval)
		if s.gw.Held(key) != want || restarted.Held(key) != want {
			t.Fatalf("unexpected hold %s, want %v", key, want)
		}
	}
	for _, action := range []string{"disable", "upsert", "unbind", "agent", "instance"} {
		t.Run("holds and queue/"+action, func(t *testing.T) {
			s, h, token, payload := setup(t)
			w := doJSON(h, "POST", base+"policies", token, payload)
			var result struct{ Item db.Policy }
			if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &result) != nil {
				t.Fatal(w.Code)
			}
			id := result.Item.ID
			key := "policy:" + id
			s.gw.Hold(key)
			apply := func() int {
				target := base + "policies/" + id
				switch action {
				case "disable":
					return doJSON(h, "PUT", target+"?force=true", token, body{"enabled": false}).Code
				case "upsert":
					payload["enabled"] = false
					return doJSON(h, "POST", base+"policies?force=true", token, payload).Code
				case "agent":
					target = base + "agents/" + result.Item.AgentID
				case "instance":
					target = base + "mysql-instances/" + result.Item.TargetID
				}
				return doJSON(h, "DELETE", target+"?force=true", token, nil).Code
			}
			queueCount := func() int64 {
				var count int64
				if err := s.gdb.Model(&db.PendingMySQLCleanup{}).Where("policy_id=?", id).Count(&count).Error; err != nil {
					t.Fatal(err)
				}
				return count
			}
			offline := true
			s.mysqlUserDropper = func(context.Context, *db.MySQLInstance, string, []string) error {
				if offline {
					return errors.New("offline")
				}
				return nil
			}
			// No account was deleted. A failed local update or delete must not queue it.
			fail := func(tx *gorm.DB) {
				if tx.Statement.Schema != nil && tx.Statement.Schema.Name == "Policy" {
					tx.AddError(errors.New("local failure"))
				}
			}
			if err := s.gdb.Callback().Update().Before("gorm:update").Register("fail_update", fail); err != nil {
				t.Fatal(err)
			}
			if err := s.gdb.Callback().Delete().Before("gorm:delete").Register("fail_delete", fail); err != nil {
				t.Fatal(err)
			}
			code := apply()
			s.gdb.Callback().Update().Remove("fail_update")
			s.gdb.Callback().Delete().Remove("fail_delete")
			var p db.Policy
			if code != 500 || queueCount() != 0 || s.gdb.First(&p, "id=?", id).Error != nil || !p.Enabled {
				t.Fatalf("rollback status=%d queue=%d active=%v", code, queueCount(), p.Enabled)
			}
			assertHeld(t, s, key, true)
			offline = false
			if code := apply(); code != 200 {
				t.Fatal(code)
			}
			assertHeld(t, s, key, false)
		})
	}
	t.Run("release failure rolls back forced cleanup and keeps old job", func(t *testing.T) {
		s, h, token, payload := setup(t)
		w := doJSON(h, "POST", base+"policies", token, payload)
		var saved struct{ Item db.Policy }
		if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &saved) != nil {
			t.Fatal(w.Code)
		}
		id := saved.Item.ID
		var p db.Policy
		var inst db.MySQLInstance
		if s.gdb.First(&p, "id=?", id).Error != nil || s.gdb.First(&inst, "id=?", p.TargetID).Error != nil {
			t.Fatal("fixture")
		}
		ro, rw := s.policyProvisionedUsers(&p)
		if err := s.recordPendingMySQLCleanup(&inst, "mock", id, "original", ro, rw); err != nil {
			t.Fatal(err)
		}
		var before db.PendingMySQLCleanup
		if err := s.gdb.First(&before, "policy_id=?", id).Error; err != nil {
			t.Fatal(err)
		}
		s.mysqlUserDropper = func(context.Context, *db.MySQLInstance, string, []string) error { return errors.New("offline") }
		denyHoldRelease(t, s)
		w = doJSON(h, "DELETE", base+"policies/"+id+"?force=true", token, nil)
		var after db.PendingMySQLCleanup
		if w.Code != 500 || s.gdb.First(&after, "id=?", before.ID).Error != nil || after.LastError != before.LastError || after.SecretEnc != before.SecretEnc {
			t.Fatalf("old task changed, status %d", w.Code)
		}
		assertHeld(t, s, "policy:"+id, true)
	})
	t.Run("normal save cannot report success if release fails", func(t *testing.T) {
		s, h, token, payload := setup(t)
		w := doJSON(h, "POST", base+"policies", token, payload)
		var saved struct{ Item db.Policy }
		if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &saved) != nil {
			t.Fatal(w.Code)
		}
		denyHoldRelease(t, s)
		w = doJSON(h, "PUT", base+"policies/"+saved.Item.ID, token, body{"rules_json": payload["rules_json"]})
		if w.Code != 500 {
			t.Fatalf("save status %d", w.Code)
		}
		assertHeld(t, s, "policy:"+saved.Item.ID, true)
	})
	t.Run("no legacy username inference", func(t *testing.T) {
		s, _, _, _ := setup(t)
		ro, rw := extractFailedUsers("", "", errors.New("offline"))
		if ro != "" || rw != "" {
			t.Fatal("guessed unknown account names")
		}
		if err := s.recordPendingMySQLCleanup(&db.MySQLInstance{}, "mock", "test", "offline", " ", ""); err == nil {
			t.Fatal("accepted anonymous cleanup")
		}
	})
	t.Run("unverified identity prevents forced deletion", func(t *testing.T) {
		s, h, token, payload := setup(t)
		w := doJSON(h, "POST", base+"policies", token, payload)
		var saved struct{ Item db.Policy }
		if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &saved) != nil {
			t.Fatal(w.Code)
		}
		id := saved.Item.ID
		var inst db.MySQLInstance
		if err := s.gdb.First(&inst, "id=?", saved.Item.TargetID).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.gdb.First(&saved.Item, "id=?", id).Error; err != nil {
			t.Fatal(err)
		}
		ro, rw := s.policyProvisionedUsers(&saved.Item)
		if err := s.recordPendingMySQLCleanup(&inst, "mock", id, "fixture", ro, rw); err != nil {
			t.Fatal(err)
		}
		var job db.PendingMySQLCleanup
		if err := s.gdb.First(&job).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.gdb.Model(&db.Policy{}).Where("id=?", id).Update("provisioned_secret_enc", "bad").Error; err != nil {
			t.Fatal(err)
		}
		s.mysqlUserDropper = func(context.Context, *db.MySQLInstance, string, []string) error {
			t.Fatal("unexpected remote drop")
			return nil
		}
		if w = doJSON(h, "POST", base+"mysql-cleanups/"+job.ID+"/retry", token, nil); w.Code != 409 {
			t.Fatal(w.Code)
		}
		if w = doJSON(h, "DELETE", base+"policies/"+id+"?force=true", token, nil); w.Code != 409 {
			t.Fatal(w.Code)
		}
		var retained db.Policy
		if err := s.gdb.First(&retained, "id=?", id).Error; err != nil || retained.ProvisionedMeta == "" {
			t.Fatal("account metadata lost", err)
		}
	})

	t.Run("cannot persist hold before remote changes", func(t *testing.T) {
		s, h, token, payload := setup(t)
		if w := doJSON(h, "POST", base+"policies", token, payload); w.Code != 201 {
			t.Fatal(w.Code)
		}
		s.mysqlUserDropper = func(context.Context, *db.MySQLInstance, string, []string) error {
			t.Fatal("unexpected remote change")
			return nil
		}
		if err := s.gdb.Callback().Create().Before("gorm:create").Register("hold_error", func(tx *gorm.DB) {
			if tx.Statement.Schema != nil && tx.Statement.Schema.Name == "AccessHold" {
				tx.AddError(errors.New("read only"))
			}
		}); err != nil {
			t.Fatal(err)
		}
		w := doJSON(h, "DELETE", base+"agents/"+payload["agent_id"].(string), token, nil)
		if w.Code != 500 {
			t.Fatalf("expected 500, got %d", w.Code)
		}
	})

	t.Run("failed rollback after narrowing grants tracks both old roles", func(t *testing.T) {
		s, h, token, payload := setup(t)
		w := doJSON(h, "POST", base+"policies", token, payload)
		var saved struct{ Item db.Policy }
		if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &saved) != nil {
			t.Fatal(w.Code)
		}
		var p db.Policy
		if err := s.gdb.First(&p, "id=?", saved.Item.ID).Error; err != nil {
			t.Fatal(err)
		}
		ro, rw := s.policyProvisionedUsers(&p)
		calls := 0
		s.mysqlSyncer = func(_ context.Context, _ *db.MySQLInstance, _, _ string, _ policy.MySQLRules, _ *db.MySQLProvisionedSecret) (*db.MySQLProvisionedSecret, error) {
			calls++
			if calls == 1 {
				return &db.MySQLProvisionedSecret{ROUser: ro, ROPass: "mock"}, nil
			}
			return nil, errors.New("restore failed after recreating RW")
		}
		failed := false
		if err := s.gdb.Callback().Update().Before("gorm:update").Register("fail_once", func(tx *gorm.DB) {
			if !failed && tx.Statement.Schema != nil && tx.Statement.Schema.Name == "Policy" {
				failed = true
				tx.AddError(errors.New("save failed"))
			}
		}); err != nil {
			t.Fatal(err)
		}
		w = doJSON(h, "PUT", base+"policies/"+p.ID, token, body{"rules_json": `{"allowed_databases":["demo"],"allowed_statements":["SELECT"]}`})
		var job db.PendingMySQLCleanup
		if w.Code != 500 || calls != 2 || s.gdb.First(&job, "policy_id=?", p.ID).Error != nil || job.ROUser != ro || job.RWUser != rw || rw == "" {
			t.Fatalf("incomplete compensation: status=%d calls=%d users=%q %q", w.Code, calls, job.ROUser, job.RWUser)
		}
	})

	t.Run("partial grant cleans the planned generation", func(t *testing.T) {
		s, h, token, payload := setup(t)
		var plan *db.MySQLProvisionedSecret
		s.mysqlSyncer = func(_ context.Context, _ *db.MySQLInstance, _, _ string, _ policy.MySQLRules, p *db.MySQLProvisionedSecret) (*db.MySQLProvisionedSecret, error) {
			plan = p
			return nil, errors.New("second grant failed")
		}
		var dropped []string
		s.mysqlUserDropper = func(_ context.Context, _ *db.MySQLInstance, _ string, users []string) error {
			dropped = users
			return nil
		}
		w := doJSON(h, "POST", base+"policies", token, payload)
		if w.Code != 400 || plan == nil || len(dropped) != 2 || dropped[0] != plan.ROUser || dropped[1] != plan.RWUser {
			t.Fatal("wrong compensation subjects", w.Code, dropped)
		}
	})
	t.Run("force partial then local failure", func(t *testing.T) {
		s, h, token, payload := setup(t)
		w := doJSON(h, "POST", base+"policies", token, payload)
		var saved struct{ Item db.Policy }
		if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &saved) != nil {
			t.Fatal(w.Code)
		}
		s.mysqlUserDropper = func(_ context.Context, _ *db.MySQLInstance, _ string, users []string) error {
			return &provision.MySQLDropError{FailedRW: true, RWUser: users[1], Err: errors.New("second drop failed")}
		}
		if err := s.gdb.Callback().Update().Before("gorm:update").Register("fail_disable", func(tx *gorm.DB) {
			if tx.Statement.Schema != nil && tx.Statement.Schema.Name == "Policy" {
				tx.AddError(errors.New("write failed"))
			}
		}); err != nil {
			t.Fatal(err)
		}
		syncer := s.mysqlSyncer
		var restored bool
		s.mysqlSyncer = func(c context.Context, i *db.MySQLInstance, p, id string, r policy.MySQLRules, old *db.MySQLProvisionedSecret) (*db.MySQLProvisionedSecret, error) {
			restored = true
			return syncer(c, i, p, id, r, old)
		}
		w = doJSON(h, "PUT", base+"policies/"+saved.Item.ID+"?force=true", token, body{"enabled": false})
		var n int64
		if err := s.gdb.Model(&db.PendingMySQLCleanup{}).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		if w.Code != 500 || !restored || n != 0 {
			t.Fatalf("status=%d restored=%v pending=%d", w.Code, restored, n)
		}
	})
	t.Run("owner and instance removal serialize", func(t *testing.T) {
		s, h, token, payload := setup(t)
		if w := doJSON(h, "POST", base+"policies", token, payload); w.Code != 201 {
			t.Fatal(w.Code)
		}
		var drops atomic.Int32
		started, release := make(chan struct{}), make(chan struct{})
		s.mysqlUserDropper = func(context.Context, *db.MySQLInstance, string, []string) error {
			if drops.Add(1) == 1 {
				close(started)
				<-release
			}
			return nil
		}
		if err := s.gdb.Callback().Delete().Before("gorm:delete").Register("fail_owner", func(tx *gorm.DB) {
			if tx.Statement.Schema != nil && tx.Statement.Schema.Name == "Agent" {
				tx.AddError(errors.New("owner delete failed"))
			}
		}); err != nil {
			t.Fatal(err)
		}
		var atRestore atomic.Int32
		syncer := s.mysqlSyncer
		s.mysqlSyncer = func(c context.Context, i *db.MySQLInstance, p, id string, r policy.MySQLRules, old *db.MySQLProvisionedSecret) (*db.MySQLProvisionedSecret, error) {
			atRestore.Store(drops.Load())
			return syncer(c, i, p, id, r, old)
		}
		done := make(chan int, 1)
		go func() { done <- doJSON(h, "DELETE", base+"agents/"+payload["agent_id"].(string), token, nil).Code }()
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			close(release)
			t.Fatal("owner drop did not start")
		}
		time.AfterFunc(100*time.Millisecond, func() { close(release) })
		w := doJSON(h, "DELETE", base+"mysql-instances/"+payload["target_id"].(string), token, nil)
		if owner := <-done; owner != 500 || w.Code != 200 || atRestore.Load() != 1 || drops.Load() != 2 {
			t.Fatalf("owner=%d target=%d restored after %d drops", owner, w.Code, atRestore.Load())
		}
	})
}
