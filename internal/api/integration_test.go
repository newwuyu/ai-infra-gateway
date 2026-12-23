package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ai-infra-gateway/internal/approval"
	"ai-infra-gateway/internal/config"
	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/executor"
	"ai-infra-gateway/internal/landlock"
	"ai-infra-gateway/internal/policy"
	"ai-infra-gateway/internal/provision"
	"ai-infra-gateway/internal/service"
	"gorm.io/gorm"
)

func setupTestServer(t *testing.T) (*Server, http.Handler, string) {
	t.Helper()
	cfg := config.Default()
	cfg.DBDriver = "sqlite"
	cfg.DBDSN = ":memory:"
	cfg.AdminUsername = "admin"
	cfg.AdminPassword = "TestPassword123!"

	gdb, err := db.Open(cfg)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	if _, _, _, err := db.SeedDefaultAdmin(gdb, cfg.AdminUsername, cfg.AdminPassword); err != nil {
		t.Fatalf("SeedDefaultAdmin: %v", err)
	}

	key, _ := crypto.ParseMasterKey("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	jwtSecret := crypto.DeriveSubKey(key, "test-jwt")
	appSvc := approval.NewService(gdb, cipher, 5)
	gwSvc := service.NewGateway(gdb, cipher, appSvc)
	srv := NewServer(gdb, cipher, jwtSecret, appSvc, gwSvc, nil)
	router := srv.Router()

	w := doJSON(router, http.MethodPost, "/api/v1/admin/auth/login", "", map[string]string{
		"username": "admin",
		"password": "TestPassword123!",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", w.Code, w.Body.String())
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &loginResp)
	return srv, router, loginResp.Token
}

func doJSON(h http.Handler, method, path, bearer string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestMandatoryAdmissionGateAndSplitTargets(t *testing.T) {
	srv, h, jwt := setupTestServer(t)

	// 1. Create SSH host (secret must never leak; starts ready=false).
	w := doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
		"name":       "app-host",
		"env":        "prod",
		"host":       "127.0.0.1",
		"port":       22,
		"admin_user": "root",
		"auth_type":  "password",
		"secret":     map[string]string{"admin_password": "SUPER_SECRET_SSH_ADMIN"},
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create ssh host: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "SUPER_SECRET_SSH_ADMIN") || strings.Contains(w.Body.String(), "secret_enc") {
		t.Fatalf("secret leaked: %s", w.Body.String())
	}
	var sshResp struct{ Item db.SSHHost }
	_ = json.Unmarshal(w.Body.Bytes(), &sshResp)
	if sshResp.Item.Ready {
		t.Fatal("new SSH host must start ready=false")
	}

	// 2. Create MySQL instance (secret must never leak; starts ready=false).
	w = doJSON(h, http.MethodPost, "/api/v1/admin/mysql-instances", jwt, map[string]any{
		"name":       "prod-db",
		"env":        "prod",
		"host":       "127.0.0.1",
		"port":       3306,
		"admin_user": "root",
		"default_db": "app",
		"secret":     map[string]string{"admin_password": "SUPER_SECRET_MYSQL_ADMIN"},
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create mysql instance: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "SUPER_SECRET_MYSQL_ADMIN") || strings.Contains(w.Body.String(), "secret_enc") {
		t.Fatalf("secret leaked: %s", w.Body.String())
	}
	var mysqlResp struct{ Item db.MySQLInstance }
	_ = json.Unmarshal(w.Body.Bytes(), &mysqlResp)

	// 3. Create Agent.
	w = doJSON(h, http.MethodPost, "/api/v1/admin/agents", jwt, map[string]any{
		"name":           "ops-agent",
		"rate_limit_rpm": 60,
	})
	var agentResp struct {
		Item  db.Agent
		Token string
	}
	_ = json.Unmarshal(w.Body.Bytes(), &agentResp)

	// 4. Attempting to bind policies to unready SSH/MySQL MUST be rejected!
	w = doJSON(h, http.MethodPost, "/api/v1/admin/policies", jwt, map[string]any{
		"agent_id":    agentResp.Item.ID,
		"target_type": "ssh",
		"target_id":   sshResp.Item.ID,
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting unready SSH host, got %d %s", w.Code, w.Body.String())
	}
	w = doJSON(h, http.MethodPost, "/api/v1/admin/policies", jwt, map[string]any{
		"agent_id":    agentResp.Item.ID,
		"target_type": "mysql",
		"target_id":   mysqlResp.Item.ID,
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting unready MySQL instance, got %d %s", w.Code, w.Body.String())
	}

	// 5. Simulate admitted SSH host (ready=true, Landlock ABI=3) and verify parent-child conflict rejected.
	srv.gdb.Model(&db.SSHHost{}).Where("id = ?", sshResp.Item.ID).Updates(map[string]any{
		"ready":        true,
		"landlock_abi": 3,
		"host_key_fp":  "SHA256:TestPinnedFP",
	})
	badRules := policy.DefaultSSHRestrictedRules()
	badRules.PathRules = []policy.PathRule{
		{Path: "/data", Read: true, Write: true, Delete: true},
		{Path: "/data/ro", Read: true, Write: false, Delete: false},
	}
	brBytes, _ := json.Marshal(badRules)
	w = doJSON(h, http.MethodPost, "/api/v1/admin/policies", jwt, map[string]any{
		"agent_id":    agentResp.Item.ID,
		"target_type": "ssh",
		"target_id":   sshResp.Item.ID,
		"rules_json":  string(brBytes),
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting Landlock parent-child narrowing, got %d %s", w.Code, w.Body.String())
	}

	// Valid Landlock path rules succeed.
	okRules := policy.DefaultSSHRestrictedRules()
	okRules.PathRules = []policy.PathRule{
		{Path: "/data/logs", Read: true},
		{Path: "/data/config", Read: true, Write: true},
	}
	okBytes, _ := json.Marshal(okRules)
	w = doJSON(h, http.MethodPost, "/api/v1/admin/policies", jwt, map[string]any{
		"agent_id":    agentResp.Item.ID,
		"target_type": "ssh",
		"target_id":   sshResp.Item.ID,
		"rules_json":  string(okBytes),
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 for valid SSH policy, got %d %s", w.Code, w.Body.String())
	}

	// 6. MCP list_instances returns ready target name & landlock_abi without IP.
	w = doJSON(h, http.MethodPost, "/mcp", agentResp.Token, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": "list_instances", "arguments": map[string]any{}},
	})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "app-host") || strings.Contains(w.Body.String(), "127.0.0.1") {
		t.Fatalf("unexpected MCP list_instances: %d %s", w.Code, w.Body.String())
	}
}

func TestMCPSingleAuthRateLimit(t *testing.T) {
	_, h, jwt := setupTestServer(t)

	w := doJSON(h, http.MethodPost, "/api/v1/admin/agents", jwt, map[string]any{
		"name":           "rl-agent",
		"rate_limit_rpm": 2,
	})
	var agentResp struct{ Token string }
	_ = json.Unmarshal(w.Body.Bytes(), &agentResp)

	call := func() *httptest.ResponseRecorder {
		return doJSON(h, http.MethodPost, "/mcp", agentResp.Token, map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params":  map[string]any{"name": "list_instances", "arguments": map[string]any{}},
		})
	}
	if w1 := call(); w1.Code != http.StatusOK {
		t.Fatalf("call 1 expected 200, got %d", w1.Code)
	}
	if w2 := call(); w2.Code != http.StatusOK {
		t.Fatalf("call 2 expected 200 (single auth), got %d", w2.Code)
	}
	if w3 := call(); w3.Code != http.StatusTooManyRequests {
		t.Fatalf("call 3 expected 429 rate limit, got %d", w3.Code)
	}
}

func TestLoginBruteForceAndPasswordRevocation(t *testing.T) {
	_, h, oldJWT := setupTestServer(t)

	w := doJSON(h, http.MethodPost, "/api/v1/admin/auth/change-password", oldJWT, map[string]string{
		"old_password": "TestPassword123!",
		"new_password": "NewStrongPassword456!",
	})
	var resp struct{ Token string }
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if w := doJSON(h, http.MethodGet, "/api/v1/admin/auth/me", oldJWT, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("old JWT must be invalidated (401), got %d", w.Code)
	}
	if w := doJSON(h, http.MethodGet, "/api/v1/admin/auth/me", resp.Token, nil); w.Code != http.StatusOK {
		t.Fatalf("new JWT must work (200), got %d", w.Code)
	}

	for i := 0; i < 5; i++ {
		w := doJSON(h, http.MethodPost, "/api/v1/admin/auth/login", "", map[string]string{
			"username": "admin",
			"password": "WrongPassword!",
		})
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, w.Code)
		}
	}
	if w := doJSON(h, http.MethodPost, "/api/v1/admin/auth/login", "", map[string]string{
		"username": "admin",
		"password": "NewStrongPassword456!",
	}); w.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 lockout, got %d", w.Code)
	}
}

func TestRunnerVersionMonitoringEndpoints(t *testing.T) {
	srv, h, jwt := setupTestServer(t)

	// Create two SSH hosts: one outdated (1.0.0, ready), one up-to-date (current version, ready).
	w := doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
		"name":       "outdated-host",
		"env":        "prod",
		"host":       "127.0.0.1",
		"port":       1,
		"admin_user": "root",
		"auth_type":  "password",
		"secret":     map[string]string{"admin_password": "pw"},
	})
	var r1 struct{ Item db.SSHHost }
	_ = json.Unmarshal(w.Body.Bytes(), &r1)
	srv.gdb.Model(&db.SSHHost{}).Where("id = ?", r1.Item.ID).Updates(map[string]any{
		"ready":          true,
		"landlock_abi":   landlock.MinLandlockABI,
		"runner_version": "1.0.0",
		"host_key_fp":    "SHA256:OutdatedFP",
	})

	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
		"name":       "current-host",
		"env":        "dev",
		"host":       "127.0.0.1",
		"port":       1,
		"admin_user": "root",
		"auth_type":  "password",
		"secret":     map[string]string{"admin_password": "pw"},
	})
	var r2 struct{ Item db.SSHHost }
	_ = json.Unmarshal(w.Body.Bytes(), &r2)
	srv.gdb.Model(&db.SSHHost{}).Where("id = ?", r2.Item.ID).Updates(map[string]any{
		"ready":          true,
		"landlock_abi":   landlock.MinLandlockABI,
		"runner_version": landlock.RunnerVersion,
		"host_key_fp":    "SHA256:CurrentFP",
	})

	// 1. List SSH hosts returns expected_runner_version.
	w = doJSON(h, http.MethodGet, "/api/v1/admin/ssh-hosts", jwt, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("list ssh-hosts: %d %s", w.Code, w.Body.String())
	}
	var listResp struct {
		Items                 []db.SSHHost `json:"items"`
		ExpectedRunnerVersion string       `json:"expected_runner_version"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &listResp)
	if listResp.ExpectedRunnerVersion != landlock.RunnerVersion {
		t.Fatalf("expected runner version %q, got %q", landlock.RunnerVersion, listResp.ExpectedRunnerVersion)
	}

	// 2. Dashboard reports exactly 1 outdated runner.
	w = doJSON(h, http.MethodGet, "/api/v1/admin/dashboard", jwt, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("dashboard: %d %s", w.Code, w.Body.String())
	}
	var dash struct {
		SSHOutdatedRunners    int64  `json:"ssh_outdated_runners"`
		ExpectedRunnerVersion string `json:"expected_runner_version"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &dash)
	if dash.SSHOutdatedRunners != 1 || dash.ExpectedRunnerVersion != landlock.RunnerVersion {
		t.Fatalf("unexpected dashboard stats: %+v", dash)
	}

	// 3. check-runner endpoint exists and fails cleanly when host has no exec key / unreachable.
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/"+r1.Item.ID+"/check-runner", jwt, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("check-runner expected 200 JSON error, got %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"ok":false`) {
		t.Fatalf("expected ok:false, got %s", w.Body.String())
	}

	// 4. upgrade-outdated targets only the outdated host and returns summary cleanly.
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/upgrade-outdated", jwt, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("upgrade-outdated expected 200, got %d %s", w.Code, w.Body.String())
	}
	var upResp struct {
		Upgraded int `json:"upgraded"`
		Failed   int `json:"failed"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &upResp)
	if upResp.Upgraded != 0 || upResp.Failed != 1 {
		t.Fatalf("expected upgraded=0 failed=1, got %+v (%s)", upResp, w.Body.String())
	}
}

func TestSSHProvisionKeyPreservationAndDBFailure(t *testing.T) {
	srv, h, jwt := setupTestServer(t)

	w := doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
		"name":       "safe-upgrade-host",
		"env":        "prod",
		"host":       "127.0.0.1",
		"port":       22,
		"admin_user": "root",
		"auth_type":  "password",
		"secret":     map[string]string{"admin_password": "pw"},
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create ssh host: %d %s", w.Code, w.Body.String())
	}
	var created struct{ Item db.SSHHost }
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	hostID := created.Item.ID
	srv.gdb.Model(&db.SSHHost{}).Where("id = ?", hostID).Update("host_key_fp", "SHA256:PinnedTestFP")

	var seenKeys []string
	var stubErr error
	stubVer := "1.0.0"
	srv.sshProvisioner = func(_ context.Context, host *db.SSHHost, sec *db.SSHHostSecret, _ func(string) ([]byte, error)) (*provision.SSHProvisionResult, error) {
		// Verify key was durably persisted in DB BEFORE the provisioner was even called.
		var dbHost db.SSHHost
		if err := srv.gdb.First(&dbHost, "id = ?", host.ID).Error; err != nil {
			return nil, err
		}
		dbSec, raw, err := executor.DecryptSSHHostSecret(srv.cipher, &dbHost)
		if err != nil {
			return nil, err
		}
		crypto.ZeroBytes(raw)
		if dbSec.ExecPrivateKey == "" || dbSec.ExecPrivateKey != sec.ExecPrivateKey {
			return nil, errors.New("exec key was not persisted in DB prior to remote provisioning")
		}
		seenKeys = append(seenKeys, sec.ExecPrivateKey)
		if stubErr != nil {
			return nil, stubErr
		}
		return &provision.SSHProvisionResult{
			Arch:          "amd64",
			LandlockABI:   landlock.MinLandlockABI,
			RunnerVersion: stubVer,
			ExecUser:      "agw_exec",
			RunnerPath:    "/usr/local/bin/gw-runner",
			Message:       "ok",
		}, nil
	}

	// 1. Initial provision generates and persists the exec key, succeeds with v1.0.0.
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/"+hostID+"/provision", jwt, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ready":true`) {
		t.Fatalf("initial provision failed: %d %s", w.Code, w.Body.String())
	}
	if len(seenKeys) != 1 || seenKeys[0] == "" {
		t.Fatalf("expected 1 persisted key, got %d", len(seenKeys))
	}
	firstKey := seenKeys[0]

	// 2. Upgrade outdated runner must reuse the EXACT same exec key (zero rotation).
	stubVer = landlock.RunnerVersion
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/upgrade-outdated", jwt, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("upgrade-outdated failed: %d %s", w.Code, w.Body.String())
	}
	var upResp struct {
		Upgraded int `json:"upgraded"`
		Failed   int `json:"failed"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &upResp)
	if upResp.Upgraded != 1 || upResp.Failed != 0 {
		t.Fatalf("expected upgraded=1 failed=0, got %+v (%s)", upResp, w.Body.String())
	}
	if len(seenKeys) != 2 || seenKeys[1] != firstKey {
		t.Fatal("upgrade must reuse the exact same ExecPrivateKey without rotation")
	}

	// 3. Transient admin SSH/network error on an already-ready host must NOT flip ready=false.
	srv.gdb.Model(&db.SSHHost{}).Where("id = ?", hostID).Update("runner_version", "1.0.0")
	stubErr = errors.New("ssh dial timeout")
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/upgrade-outdated", jwt, nil)
	_ = json.Unmarshal(w.Body.Bytes(), &upResp)
	if upResp.Upgraded != 0 || upResp.Failed != 1 {
		t.Fatalf("expected upgraded=0 failed=1 on transient error, got %+v", upResp)
	}
	var afterTransient db.SSHHost
	_ = srv.gdb.First(&afterTransient, "id = ?", hostID).Error
	if !afterTransient.Ready {
		t.Fatal("transient upgrade error must keep already-ready host ready=true")
	}

	// 4. ErrLandlockGateFailed MUST flip ready=false.
	stubErr = fmt.Errorf("%w: abi v2", provision.ErrLandlockGateFailed)
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/upgrade-outdated", jwt, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("upgrade-outdated gate fail: %d %s", w.Code, w.Body.String())
	}
	var afterGateFail db.SSHHost
	_ = srv.gdb.First(&afterGateFail, "id = ?", hostID).Error
	if afterGateFail.Ready {
		t.Fatal("ErrLandlockGateFailed must set ready=false")
	}

	// 5. Post-provision DB write failure must return 500 on single provision and failed=1 on batch upgrade,
	//    never misreporting success, and preserve the ExecPrivateKey in DB.
	stubErr = nil
	stubVer = landlock.RunnerVersion
	cbName := "test_fail_ready_update"
	if err := srv.gdb.Callback().Update().Before("gorm:update").Register(cbName, func(tx *gorm.DB) {
		if m, ok := tx.Statement.Dest.(map[string]any); ok {
			if r, has := m["ready"]; has && r == true {
				_ = tx.AddError(errors.New("simulated db write failure"))
			}
		}
	}); err != nil {
		t.Fatalf("register callback: %v", err)
	}
	defer func() { _ = srv.gdb.Callback().Update().Remove(cbName) }()

	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/"+hostID+"/provision", jwt, nil)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected HTTP 500 on post-provision DB failure, got %d %s", w.Code, w.Body.String())
	}

	// Mark host ready & outdated so batch upgrade selects it (#37 only upgrades ready outdated hosts).
	_ = srv.gdb.Model(&db.SSHHost{}).Where("id = ?", hostID).Updates(map[string]any{"runner_version": "1.0.0"}).Error
	if err := srv.gdb.Callback().Update().Remove(cbName); err != nil {
		t.Fatalf("remove callback: %v", err)
	}
	_ = srv.gdb.Model(&db.SSHHost{}).Where("id = ?", hostID).Update("ready", true).Error
	if err := srv.gdb.Callback().Update().Before("gorm:update").Register(cbName, func(tx *gorm.DB) {
		if m, ok := tx.Statement.Dest.(map[string]any); ok {
			if r, has := m["ready"]; has && r == true {
				_ = tx.AddError(errors.New("simulated db write failure"))
			}
		}
	}); err != nil {
		t.Fatalf("re-register callback: %v", err)
	}
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/upgrade-outdated", jwt, nil)
	_ = json.Unmarshal(w.Body.Bytes(), &upResp)
	if upResp.Upgraded != 0 || upResp.Failed != 1 {
		t.Fatalf("expected upgraded=0 failed=1 on DB failure, got %+v (%s)", upResp, w.Body.String())
	}

	var finalHost db.SSHHost
	_ = srv.gdb.First(&finalHost, "id = ?", hostID).Error
	finalSec, raw, err := executor.DecryptSSHHostSecret(srv.cipher, &finalHost)
	if err != nil {
		t.Fatalf("decrypt final secret: %v", err)
	}
	crypto.ZeroBytes(raw)
	if finalSec.ExecPrivateKey != firstKey {
		t.Fatal("ExecPrivateKey must remain intact in DB after failed DB status update")
	}
}

func TestConcurrentFirstProvisionSharesSingleKey(t *testing.T) {
	srv, h, jwt := setupTestServer(t)

	w := doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
		"name":       "concurrent-host",
		"env":        "prod",
		"host":       "127.0.0.1",
		"port":       22,
		"admin_user": "root",
		"auth_type":  "password",
		"secret":     map[string]string{"admin_password": "pw"},
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create ssh host: %d %s", w.Code, w.Body.String())
	}
	var created struct{ Item db.SSHHost }
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	hostID := created.Item.ID
	srv.gdb.Model(&db.SSHHost{}).Where("id = ?", hostID).Update("host_key_fp", "SHA256:ConcurrentFP")

	var (
		inFlight    atomic.Int32
		maxInFlight atomic.Int32
		mu          sync.Mutex
		seenKeys    []string
	)
	srv.sshProvisioner = func(_ context.Context, _ *db.SSHHost, sec *db.SSHHostSecret, _ func(string) ([]byte, error)) (*provision.SSHProvisionResult, error) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)

		time.Sleep(50 * time.Millisecond)
		mu.Lock()
		seenKeys = append(seenKeys, sec.ExecPrivateKey)
		mu.Unlock()
		return &provision.SSHProvisionResult{
			Arch:          "amd64",
			LandlockABI:   landlock.MinLandlockABI,
			RunnerVersion: landlock.RunnerVersion,
			ExecUser:      "agw_exec",
			RunnerPath:    "/usr/local/bin/gw-runner",
			Message:       "ok",
		}, nil
	}

	const n = 5
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rw := doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/"+hostID+"/provision", jwt, nil)
			if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), `"ready":true`) {
				errs <- fmt.Errorf("unexpected response: %d %s", rw.Code, rw.Body.String())
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	if got := maxInFlight.Load(); got != 1 {
		t.Fatalf("expected strictly serialized provisioning (max in-flight=1), got %d", got)
	}
	if len(seenKeys) != n {
		t.Fatalf("expected %d provision calls, got %d", n, len(seenKeys))
	}
	var dbHost db.SSHHost
	if err := srv.gdb.First(&dbHost, "id = ?", hostID).Error; err != nil {
		t.Fatalf("load host: %v", err)
	}
	dbSec, raw, err := executor.DecryptSSHHostSecret(srv.cipher, &dbHost)
	if err != nil {
		t.Fatalf("decrypt secret: %v", err)
	}
	crypto.ZeroBytes(raw)
	if dbSec.ExecPrivateKey == "" {
		t.Fatal("expected persisted ExecPrivateKey in DB")
	}
	for i, k := range seenKeys {
		if k != dbSec.ExecPrivateKey {
			t.Fatalf("call %d received divergent ExecPrivateKey", i)
		}
	}
}

func TestPolicyDisabledCreateAndSSHUpdateLock(t *testing.T) {
	srv, h, jwt := setupTestServer(t)

	// Setup ready SSH host and Agent.
	w := doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
		"name":       "lock-host",
		"env":        "prod",
		"host":       "10.0.0.10",
		"port":       22,
		"admin_user": "root",
		"auth_type":  "password",
		"secret":     map[string]string{"admin_password": "pw1"},
	})
	var hostResp struct{ Item db.SSHHost }
	_ = json.Unmarshal(w.Body.Bytes(), &hostResp)
	hostID := hostResp.Item.ID
	srv.gdb.Model(&db.SSHHost{}).Where("id = ?", hostID).Updates(map[string]any{
		"ready":        true,
		"landlock_abi": landlock.MinLandlockABI,
		"host_key_fp":  "SHA256:LockFP",
	})

	w = doJSON(h, http.MethodPost, "/api/v1/admin/agents", jwt, map[string]any{"name": "lock-agent"})
	var agentResp struct{ Item db.Agent }
	_ = json.Unmarshal(w.Body.Bytes(), &agentResp)

	// #01: Creating a policy with enabled=false MUST persist enabled=false (not GORM default:true).
	disabled := false
	w = doJSON(h, http.MethodPost, "/api/v1/admin/policies", jwt, map[string]any{
		"agent_id":    agentResp.Item.ID,
		"target_type": "ssh",
		"target_id":   hostID,
		"enabled":     disabled,
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create disabled policy: %d %s", w.Code, w.Body.String())
	}
	var polResp struct{ Item db.Policy }
	_ = json.Unmarshal(w.Body.Bytes(), &polResp)
	if polResp.Item.Enabled {
		t.Fatal("policy created with enabled=false was saved as enabled=true")
	}

	// #02: Concurrent updateSSHHost (changing admin password) and provisionSSHHost must serialize
	// and never overwrite the freshly generated ExecPrivateKey.
	srv.sshProvisioner = func(_ context.Context, _ *db.SSHHost, _ *db.SSHHostSecret, _ func(string) ([]byte, error)) (*provision.SSHProvisionResult, error) {
		time.Sleep(60 * time.Millisecond)
		return &provision.SSHProvisionResult{
			Arch:          "amd64",
			LandlockABI:   landlock.MinLandlockABI,
			RunnerVersion: landlock.RunnerVersion,
			ExecUser:      "agw_exec",
			RunnerPath:    "/usr/local/bin/gw-runner",
			Message:       "ok",
		}, nil
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/"+hostID+"/provision", jwt, nil)
	}()
	go func() {
		defer wg.Done()
		time.Sleep(15 * time.Millisecond)
		_ = doJSON(h, http.MethodPut, "/api/v1/admin/ssh-hosts/"+hostID, jwt, map[string]any{
			"name":       "lock-host",
			"env":        "prod",
			"host":       "10.0.0.10",
			"port":       22,
			"admin_user": "root",
			"auth_type":  "password",
			"secret":     map[string]string{"admin_password": "pw2"},
		})
	}()
	wg.Wait()

	var afterHost db.SSHHost
	_ = srv.gdb.First(&afterHost, "id = ?", hostID).Error
	sec, raw, err := executor.DecryptSSHHostSecret(srv.cipher, &afterHost)
	if err != nil {
		t.Fatalf("decrypt host secret: %v", err)
	}
	crypto.ZeroBytes(raw)
	if sec.ExecPrivateKey == "" {
		t.Fatal("concurrent updateSSHHost overwrote freshly generated ExecPrivateKey")
	}
	if sec.AdminPassword != "pw2" {
		t.Fatalf("expected updated admin password pw2, got %q", sec.AdminPassword)
	}

	// #07 (SSH): Changing host address disables bound policies and invalidates pending approvals.
	_ = srv.gdb.Model(&db.Policy{}).Where("id = ?", polResp.Item.ID).Update("enabled", true).Error
	ticket, _ := srv.approval.CreatePending(approval.CreateParams{
		TraceID: "tr-ssh", AgentID: agentResp.Item.ID, TargetType: "ssh", TargetID: hostID,
		ActionType: "ssh_exec", EnvFingerprint: "10.0.0.10:22", NormalizedPayload: "ls /data",
	})
	w = doJSON(h, http.MethodPut, "/api/v1/admin/ssh-hosts/"+hostID, jwt, map[string]any{
		"name":       "lock-host",
		"env":        "prod",
		"host":       "10.0.0.99",
		"port":       22,
		"admin_user": "root",
		"auth_type":  "password",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("update ssh host addr: %d %s", w.Code, w.Body.String())
	}
	var pAfter db.Policy
	_ = srv.gdb.First(&pAfter, "id = ?", polResp.Item.ID).Error
	if pAfter.Enabled {
		t.Fatal("changing SSH host address must disable bound policy")
	}
	var tAfter db.ApprovalRequest
	_ = srv.gdb.First(&tAfter, "id = ?", ticket.ID).Error
	if tAfter.Status != "expired" {
		t.Fatalf("changing SSH host address must expire pending approval, got %q", tAfter.Status)
	}
}

func TestMySQLPolicyLifecycleConsistencyAndCleanup(t *testing.T) {
	srv, h, jwt := setupTestServer(t)

	var (
		syncCalls int
		dropCalls []string
		dropErr   error
	)
	srv.mysqlSyncer = func(_ context.Context, _ *db.MySQLInstance, _, policyID string, _ policy.MySQLRules, _ *db.MySQLProvisionedSecret) (*db.MySQLProvisionedSecret, error) {
		syncCalls++
		ro, rw := provision.PolicyMySQLUserNames(policyID)
		return &db.MySQLProvisionedSecret{ROUser: ro, ROPass: "p1", RWUser: rw, RWPass: "p2"}, nil
	}
	srv.mysqlDropper = func(_ context.Context, _ *db.MySQLInstance, _, policyID string) error {
		dropCalls = append(dropCalls, policyID)
		return dropErr
	}

	w := doJSON(h, http.MethodPost, "/api/v1/admin/mysql-instances", jwt, map[string]any{
		"name":       "orders-db",
		"env":        "prod",
		"host":       "10.0.1.10",
		"port":       3306,
		"admin_user": "root",
		"default_db": "orders",
		"secret":     map[string]string{"admin_password": "pw"},
	})
	var instResp struct{ Item db.MySQLInstance }
	_ = json.Unmarshal(w.Body.Bytes(), &instResp)
	instID := instResp.Item.ID
	srv.gdb.Model(&db.MySQLInstance{}).Where("id = ?", instID).Update("ready", true)

	w = doJSON(h, http.MethodPost, "/api/v1/admin/agents", jwt, map[string]any{"name": "db-agent"})
	var agentResp struct{ Item db.Agent }
	_ = json.Unmarshal(w.Body.Bytes(), &agentResp)
	agentID := agentResp.Item.ID

	// #05: Compensating drop runs when DB Create fails after syncing MySQL users.
	cbName := "test_fail_policy_create"
	if err := srv.gdb.Callback().Create().Before("gorm:create").Register(cbName, func(tx *gorm.DB) {
		if tx.Statement.Schema != nil && tx.Statement.Schema.Table == "policies" {
			_ = tx.AddError(errors.New("simulated policy create failure"))
		}
	}); err != nil {
		t.Fatalf("register callback: %v", err)
	}
	w = doJSON(h, http.MethodPost, "/api/v1/admin/policies", jwt, map[string]any{
		"agent_id":    agentID,
		"target_type": "mysql",
		"rules_json":  `{"allowed_databases":["orders"],"allowed_statements":["SELECT"]}`,
		"target_id":   instID,
	})
	_ = srv.gdb.Callback().Create().Remove(cbName)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on failed policy create, got %d %s", w.Code, w.Body.String())
	}
	if syncCalls != 1 || len(dropCalls) != 1 {
		t.Fatalf("expected compensating drop after failed create: sync=%d drop=%d", syncCalls, len(dropCalls))
	}

	// Create valid policy now.
	dropCalls = nil
	w = doJSON(h, http.MethodPost, "/api/v1/admin/policies", jwt, map[string]any{
		"agent_id":    agentID,
		"target_type": "mysql",
		"rules_json":  `{"allowed_databases":["orders"],"allowed_statements":["SELECT"]}`,
		"target_id":   instID,
		"enabled":     true,
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create mysql policy: %d %s", w.Code, w.Body.String())
	}
	var polResp struct{ Item db.Policy }
	_ = json.Unmarshal(w.Body.Bytes(), &polResp)
	polID := polResp.Item.ID

	// #07 (MySQL): Changing default_db cleans old accounts, disables policy, clears creds, expires approvals.
	ticket, _ := srv.approval.CreatePending(approval.CreateParams{
		TraceID: "tr-sql", AgentID: agentID, TargetType: "mysql", TargetID: instID,
		ActionType: "mysql_query", EnvFingerprint: "10.0.1.10:3306/orders", NormalizedPayload: "UPDATE t SET a=1 WHERE id=1",
	})
	dropCalls = nil
	w = doJSON(h, http.MethodPut, "/api/v1/admin/mysql-instances/"+instID, jwt, map[string]any{
		"name":       "orders-db",
		"env":        "prod",
		"host":       "10.0.1.10",
		"port":       3306,
		"admin_user": "root",
		"default_db": "orders_v2",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("update mysql instance: %d %s", w.Code, w.Body.String())
	}
	if len(dropCalls) != 1 || dropCalls[0] != polID {
		t.Fatalf("expected old policy user cleanup on target change, got %v", dropCalls)
	}
	var polAfter db.Policy
	_ = srv.gdb.First(&polAfter, "id = ?", polID).Error
	if polAfter.Enabled || polAfter.ProvisionedSecretEnc != "" || polAfter.ProvisionedMeta != "" {
		t.Fatalf("expected policy disabled and creds cleared, got enabled=%v encLen=%d meta=%q", polAfter.Enabled, len(polAfter.ProvisionedSecretEnc), polAfter.ProvisionedMeta)
	}
	var ticketAfter db.ApprovalRequest
	_ = srv.gdb.First(&ticketAfter, "id = ?", ticket.ID).Error
	if ticketAfter.Status != "expired" {
		t.Fatalf("expected approval expired on target change, got %q", ticketAfter.Status)
	}

	// Re-enabling a cleared MySQL policy syncs accounts automatically once instance is ready.
	srv.gdb.Model(&db.MySQLInstance{}).Where("id = ?", instID).Update("ready", true)
	prevSync := syncCalls
	w = doJSON(h, http.MethodPut, "/api/v1/admin/policies/"+polID, jwt, map[string]any{"enabled": true})
	if w.Code != 400 || syncCalls != prevSync {
		t.Fatal("stale database scope must be rejected before sync")
	}
	w = doJSON(h, http.MethodPut, "/api/v1/admin/policies/"+polID, jwt, map[string]any{"enabled": true, "rules_json": `{"allowed_databases":["orders_v2"],"allowed_statements":["SELECT"]}`})
	if w.Code != http.StatusOK {
		t.Fatalf("re-enable mysql policy: %d %s", w.Code, w.Body.String())
	}
	if syncCalls != prevSync+1 {
		t.Fatalf("expected mysqlSyncer to run when re-enabling cleared policy, prev=%d now=%d", prevSync, syncCalls)
	}

	// #06: deletePolicy / deleteAgent / deleteMySQLInstance return 409 when drop fails, succeed with ?force=true.
	dropErr = errors.New("mysql unreachable")
	if w := doJSON(h, http.MethodDelete, "/api/v1/admin/policies/"+polID, jwt, nil); w.Code != http.StatusConflict {
		t.Fatalf("deletePolicy expected 409 on drop failure, got %d %s", w.Code, w.Body.String())
	}
	if w := doJSON(h, http.MethodDelete, "/api/v1/admin/agents/"+agentID, jwt, nil); w.Code != http.StatusConflict {
		t.Fatalf("deleteAgent expected 409 on drop failure, got %d %s", w.Code, w.Body.String())
	}
	if w := doJSON(h, http.MethodDelete, "/api/v1/admin/mysql-instances/"+instID, jwt, nil); w.Code != http.StatusConflict {
		t.Fatalf("deleteMySQLInstance expected 409 on drop failure, got %d %s", w.Code, w.Body.String())
	}

	// Force delete policy succeeds.
	if w := doJSON(h, http.MethodDelete, "/api/v1/admin/policies/"+polID+"?force=true", jwt, nil); w.Code != http.StatusOK {
		t.Fatalf("force deletePolicy expected 200, got %d %s", w.Code, w.Body.String())
	}

	// Recreate policy and verify clean deleteAgent triggers mysqlDropper and succeeds when dropErr == nil.
	dropErr = nil
	dropCalls = nil
	w = doJSON(h, http.MethodPost, "/api/v1/admin/policies", jwt, map[string]any{
		"agent_id":    agentID,
		"target_type": "mysql",
		"rules_json":  `{"allowed_databases":["orders_v2"],"allowed_statements":["SELECT"]}`,
		"target_id":   instID,
	})
	var pol2Resp struct{ Item db.Policy }
	_ = json.Unmarshal(w.Body.Bytes(), &pol2Resp)
	if w := doJSON(h, http.MethodDelete, "/api/v1/admin/agents/"+agentID, jwt, nil); w.Code != http.StatusOK {
		t.Fatalf("deleteAgent expected 200 when cleanup succeeds, got %d %s", w.Code, w.Body.String())
	}
	if len(dropCalls) != 1 || dropCalls[0] != pol2Resp.Item.ID {
		t.Fatalf("expected deleteAgent to drop policy user %s, got %v", pol2Resp.Item.ID, dropCalls)
	}
}

func TestHardeningAgentExistenceDisabledMySQLDBFirstAndSSHClear(t *testing.T) {
	srv, h, jwt := setupTestServer(t)

	syncCalls := 0
	var dropCalls []string
	srv.mysqlSyncer = func(_ context.Context, _ *db.MySQLInstance, _, policyID string, _ policy.MySQLRules, _ *db.MySQLProvisionedSecret) (*db.MySQLProvisionedSecret, error) {
		syncCalls++
		ro, rw := provision.PolicyMySQLUserNames(policyID)
		return &db.MySQLProvisionedSecret{ROUser: ro, ROPass: "p1", RWUser: rw, RWPass: "p2"}, nil
	}
	srv.mysqlDropper = func(_ context.Context, _ *db.MySQLInstance, _, policyID string) error {
		dropCalls = append(dropCalls, policyID)
		return nil
	}

	// Create two MySQL instances (second used to trigger duplicate-name update failure).
	w := doJSON(h, http.MethodPost, "/api/v1/admin/mysql-instances", jwt, map[string]any{
		"name": "primary-db", "env": "prod", "host": "10.0.2.1", "port": 3306,
		"admin_user": "root", "default_db": "app1", "secret": map[string]string{"admin_password": "pw"},
	})
	var inst1 struct{ Item db.MySQLInstance }
	_ = json.Unmarshal(w.Body.Bytes(), &inst1)
	srv.gdb.Model(&db.MySQLInstance{}).Where("id = ?", inst1.Item.ID).Update("ready", true)

	_ = doJSON(h, http.MethodPost, "/api/v1/admin/mysql-instances", jwt, map[string]any{
		"name": "conflict-db", "env": "prod", "host": "10.0.2.2", "port": 3306,
		"admin_user": "root", "default_db": "app2", "secret": map[string]string{"admin_password": "pw"},
	})

	// 1. Creating policy for non-existent Agent MUST return 404 and never call mysqlSyncer.
	w = doJSON(h, http.MethodPost, "/api/v1/admin/policies", jwt, map[string]any{
		"agent_id": "missing-agent-id", "target_type": "mysql", "target_id": inst1.Item.ID,
	})
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing agent, got %d %s", w.Code, w.Body.String())
	}
	if syncCalls != 0 {
		t.Fatalf("mysqlSyncer must not run for missing agent, got %d calls", syncCalls)
	}

	// Create valid agent.
	w = doJSON(h, http.MethodPost, "/api/v1/admin/agents", jwt, map[string]any{"name": "harden-agent"})
	var ag struct{ Item db.Agent }
	_ = json.Unmarshal(w.Body.Bytes(), &ag)

	// 2. Creating disabled MySQL policy MUST NOT provision live DB accounts.
	disabled := false
	w = doJSON(h, http.MethodPost, "/api/v1/admin/policies", jwt, map[string]any{
		"agent_id": ag.Item.ID, "target_type": "mysql", "target_id": inst1.Item.ID, "enabled": disabled, "rules_json": `{"allowed_databases":["app1"],"allowed_statements":["SELECT"]}`,
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create disabled mysql policy: %d %s", w.Code, w.Body.String())
	}
	if syncCalls != 0 {
		t.Fatalf("disabled MySQL policy must not call mysqlSyncer, got %d", syncCalls)
	}
	var pol struct{ Item db.Policy }
	_ = json.Unmarshal(w.Body.Bytes(), &pol)

	// Enabling it provisions accounts once.
	w = doJSON(h, http.MethodPut, "/api/v1/admin/policies/"+pol.Item.ID, jwt, map[string]any{"enabled": true})
	if w.Code != http.StatusOK || syncCalls != 1 {
		t.Fatalf("enabling policy expected 200 & syncCalls=1, got %d sync=%d %s", w.Code, syncCalls, w.Body.String())
	}

	// 3. Updating MySQL instance with a failing local save (duplicate name) MUST NOT drop remote accounts.
	dropCalls = nil
	w = doJSON(h, http.MethodPut, "/api/v1/admin/mysql-instances/"+inst1.Item.ID, jwt, map[string]any{
		"name": "conflict-db", "env": "prod", "host": "10.0.2.1", "port": 3306,
		"admin_user": "root", "default_db": "app1_new",
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on duplicate name update, got %d %s", w.Code, w.Body.String())
	}
	if len(dropCalls) != 0 {
		t.Fatalf("failed local MySQL update must not drop remote accounts, got %v", dropCalls)
	}

	// 4. SSH host address change clears stale fingerprint, runner version, arch, and last check fields.
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
		"name": "clear-ssh", "env": "prod", "host": "10.0.3.1", "port": 22,
		"admin_user": "root", "auth_type": "password", "secret": map[string]string{"admin_password": "pw"},
	})
	var sh struct{ Item db.SSHHost }
	_ = json.Unmarshal(w.Body.Bytes(), &sh)
	now := time.Now()
	srv.gdb.Model(&db.SSHHost{}).Where("id = ?", sh.Item.ID).Updates(map[string]any{
		"host_key_fp": "SHA256:OldFP", "ready": true, "landlock_abi": 3,
		"runner_version": "1.1.0", "arch": "amd64",
		"last_check_status": "ok", "last_check_msg": "old ok", "last_check_at": &now,
	})
	w = doJSON(h, http.MethodPut, "/api/v1/admin/ssh-hosts/"+sh.Item.ID, jwt, map[string]any{
		"name": "clear-ssh", "env": "prod", "host": "10.0.3.9", "port": 22,
		"admin_user": "root", "auth_type": "password",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("update ssh host: %d %s", w.Code, w.Body.String())
	}
	var shAfter db.SSHHost
	_ = srv.gdb.First(&shAfter, "id = ?", sh.Item.ID).Error
	if shAfter.HostKeyFP != "" || shAfter.RunnerVersion != "" || shAfter.Arch != "" ||
		shAfter.LastCheckStatus != "" || shAfter.LastCheckMsg != "" || shAfter.LastCheckAt != nil || shAfter.Ready {
		t.Fatalf("expected all stale SSH telemetry cleared after address change, got %+v", shAfter)
	}
}

func TestConsolidatedReviewRegressions(t *testing.T) {
	srv, h, jwt := setupTestServer(t)

	// #41: GET /mcp returns 405 Method Not Allowed.
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /mcp expected 405, got %d", rw.Code)
	}

	// #15: Creating Agent with explicit max_consecutive_denies=0 persists 0 (not default 10).
	w := doJSON(h, http.MethodPost, "/api/v1/admin/agents", jwt, map[string]any{
		"name": "zero-breaker-agent", "max_consecutive_denies": 0,
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create agent: %d %s", w.Code, w.Body.String())
	}
	var agResp struct{ Item db.Agent }
	_ = json.Unmarshal(w.Body.Bytes(), &agResp)
	if agResp.Item.MaxConsecutiveDenies != 0 {
		t.Fatalf("expected max_consecutive_denies=0 preserved, got %d", agResp.Item.MaxConsecutiveDenies)
	}

	// #38: SSH host rejects exec_user == admin_user.
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
		"name": "same-user", "env": "prod", "host": "10.9.0.1", "port": 22,
		"admin_user": "ops", "exec_user": "ops", "auth_type": "password",
		"secret": map[string]string{"admin_password": "pw"},
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting exec_user==admin_user, got %d %s", w.Code, w.Body.String())
	}

	// #37: Batch upgrade selects strictly older ready hosts only (skips newer 1.2.0 and unknown/unready).
	mkHost := func(name string, port int, ready bool, ver string) string {
		r := doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
			"name": name, "env": "prod", "host": "10.9.1.1", "port": port,
			"admin_user": "root", "auth_type": "password",
			"secret": map[string]string{"admin_password": "pw"},
		})
		var hr struct{ Item db.SSHHost }
		_ = json.Unmarshal(r.Body.Bytes(), &hr)
		srv.gdb.Model(&db.SSHHost{}).Where("id = ?", hr.Item.ID).Updates(map[string]any{
			"ready": ready, "host_key_fp": "SHA256:FP", "runner_version": ver, "landlock_abi": 3,
		})
		return hr.Item.ID
	}
	oldID := mkHost("old-host", 2201, true, "1.0.0")
	_ = mkHost("newer-host", 2202, true, "1.2.0")
	_ = mkHost("unknown-host", 2203, true, "")
	_ = mkHost("unready-host", 2204, false, "1.0.0")

	var upgradedIDs []string
	srv.sshProvisioner = func(_ context.Context, host *db.SSHHost, _ *db.SSHHostSecret, _ func(string) ([]byte, error)) (*provision.SSHProvisionResult, error) {
		upgradedIDs = append(upgradedIDs, host.ID)
		return &provision.SSHProvisionResult{
			Arch: "amd64", LandlockABI: 3, RunnerVersion: landlock.RunnerVersion,
			ExecUser: "agw_exec", RunnerPath: "/usr/local/bin/gw-runner", Message: "ok",
		}, nil
	}
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/upgrade-outdated", jwt, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("upgrade-outdated: %d %s", w.Code, w.Body.String())
	}
	if len(upgradedIDs) != 1 || upgradedIDs[0] != oldID {
		t.Fatalf("expected only old-host (%s) upgraded, got %v", oldID, upgradedIDs)
	}

	// #39: ClearAdminPassphrase and ResetFingerprint work explicitly.
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
		"name": "key-host", "env": "dev", "host": "10.9.2.1", "port": 22,
		"admin_user": "root", "auth_type": "private_key",
		"secret": map[string]string{"admin_private_key": "k1", "admin_passphrase": "secret-passphrase"},
	})
	var kh struct{ Item db.SSHHost }
	_ = json.Unmarshal(w.Body.Bytes(), &kh)
	srv.gdb.Model(&db.SSHHost{}).Where("id = ?", kh.Item.ID).Update("host_key_fp", "SHA256:OldKeyFP")
	w = doJSON(h, http.MethodPut, "/api/v1/admin/ssh-hosts/"+kh.Item.ID, jwt, map[string]any{
		"name": "key-host", "env": "dev", "host": "10.9.2.1", "port": 22,
		"admin_user": "root", "auth_type": "private_key", "reset_fingerprint": true,
		"secret": map[string]any{"clear_admin_passphrase": true},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("update key-host: %d %s", w.Code, w.Body.String())
	}
	var khAfter db.SSHHost
	_ = srv.gdb.First(&khAfter, "id = ?", kh.Item.ID).Error
	khSec, raw, _ := executor.DecryptSSHHostSecret(srv.cipher, &khAfter)
	crypto.ZeroBytes(raw)
	if khAfter.HostKeyFP != "" || khSec.AdminPassphrase != "" {
		t.Fatalf("expected fingerprint and passphrase cleared, got fp=%q passLen=%d", khAfter.HostKeyFP, len(khSec.AdminPassphrase))
	}

	// #33: A single corrupted legacy policy row does not break GET /policies with 500.
	_ = srv.gdb.Model(&db.Policy{}).Create(map[string]any{
		"id": "bad-legacy-pol", "agent_id": agResp.Item.ID, "target_type": "mysql", "target_id": "m-x",
		"enabled": false, "preset": "mysql_ro",
		"rules_json": `{"allowed_databases":["demo"],"allowed_statements":["SELECT"],"mask_columns":[{"pattern":"[bad","strategy":"redact"}]}`,
		"created_at": time.Now(), "updated_at": time.Now(),
	}).Error
	w = doJSON(h, http.MethodGet, "/api/v1/admin/policies", jwt, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "bad-legacy-pol") || !strings.Contains(w.Body.String(), "rule_errors") {
		t.Fatalf("listPolicies expected 200 with rule_errors, got %d %s", w.Code, w.Body.String())
	}
}

func TestReview2210FixesIntegration(t *testing.T) {
	srv, h, jwt := setupTestServer(t)

	// Stub MySQL provisioner sync/drop.
	var dropCalls atomic.Int32
	var syncFail atomic.Bool
	var dropFail atomic.Bool
	srv.mysqlSyncer = func(_ context.Context, _ *db.MySQLInstance, _ string, polID string, _ policy.MySQLRules, _ *db.MySQLProvisionedSecret) (*db.MySQLProvisionedSecret, error) {
		if syncFail.Load() {
			return nil, errors.New("simulated mid-sync grant failure")
		}
		ro, rw := provision.PolicyMySQLUserNames(polID)
		return &db.MySQLProvisionedSecret{ROUser: ro, ROPass: "ro-pw", RWUser: rw, RWPass: "rw-pw"}, nil
	}
	srv.mysqlDropper = func(_ context.Context, _ *db.MySQLInstance, _ string, _ string) error {
		dropCalls.Add(1)
		if dropFail.Load() {
			return errors.New("remote mysql unreachable")
		}
		return nil
	}

	// Create Agent (RPM=2 for MCP test #41) and ready MySQL instance.
	w := doJSON(h, http.MethodPost, "/api/v1/admin/agents", jwt, map[string]any{"name": "r2210-agent", "rate_limit_rpm": 2})
	if w.Code != http.StatusCreated {
		t.Fatalf("create agent: %d %s", w.Code, w.Body.String())
	}
	var ag struct {
		Item  db.Agent `json:"item"`
		Token string   `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &ag)

	w = doJSON(h, http.MethodPost, "/api/v1/admin/mysql-instances", jwt, map[string]any{
		"name": "r2210-db", "env": "dev", "host": "10.1.0.1", "port": 3306,
		"admin_user": "root", "default_db": "demo", "secret": map[string]string{"admin_password": "pw"},
	})
	var mi struct{ Item db.MySQLInstance }
	_ = json.Unmarshal(w.Body.Bytes(), &mi)
	srv.gdb.Model(&db.MySQLInstance{}).Where("id = ?", mi.Item.ID).Update("ready", true)

	// #41: MCP handshake + notifications do not exhaust RPM=2; batch ping returns HTTP 200 array of 2.
	mcpCall := func(body any) *httptest.ResponseRecorder {
		return doJSON(h, http.MethodPost, "/mcp", ag.Token, body)
	}
	if resp := mcpCall(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"}); resp.Code != http.StatusOK {
		t.Fatalf("mcp initialize: %d %s", resp.Code, resp.Body.String())
	}
	if resp := mcpCall(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); resp.Code != http.StatusAccepted {
		t.Fatalf("mcp initialized notif: %d %s", resp.Code, resp.Body.String())
	}
	batchResp := mcpCall([]map[string]any{
		{"jsonrpc": "2.0", "id": 2, "method": "ping"},
		{"jsonrpc": "2.0", "id": 3, "method": "ping"},
	})
	if batchResp.Code != http.StatusOK || !strings.HasPrefix(strings.TrimSpace(batchResp.Body.String()), "[") {
		t.Fatalf("mcp batch ping expected 200 JSON array, got %d %s", batchResp.Code, batchResp.Body.String())
	}
	var batchOut []map[string]any
	if err := json.Unmarshal(batchResp.Body.Bytes(), &batchOut); err != nil || len(batchOut) != 2 {
		t.Fatalf("expected 2 batch responses, got %s", batchResp.Body.String())
	}
	// Third billable request must now hit 429.
	if resp := mcpCall(map[string]any{"jsonrpc": "2.0", "id": 4, "method": "tools/list"}); resp.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 3rd billable MCP call with rpm=2, got %d", resp.Code)
	}

	// #04: Disabling then re-enabling the same policy expires old approved ticket.
	w = doJSON(h, http.MethodPost, "/api/v1/admin/policies", jwt, map[string]any{
		"agent_id": ag.Item.ID, "target_type": "mysql", "target_id": mi.Item.ID,
		"enabled": true, "preset": "mysql_rw_approval",
		"rules_json": `{"allowed_databases":["demo"],"allowed_statements":["SELECT"],"approval_statements":["INSERT"]}`,
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create policy: %d %s", w.Code, w.Body.String())
	}
	var polResp struct{ Item db.Policy }
	_ = json.Unmarshal(w.Body.Bytes(), &polResp)
	polID := polResp.Item.ID

	ticket, err := srv.approval.CreatePending(approval.CreateParams{
		TraceID: "tr-04", AgentID: ag.Item.ID, AgentName: ag.Item.Name,
		TargetType: "mysql", TargetID: mi.Item.ID, TargetName: mi.Item.Name,
		ActionType: "mysql_query", EnvFingerprint: fmt.Sprintf("%s:%d/%s|pol:%s", mi.Item.Host, mi.Item.Port, mi.Item.DefaultDB, polID),
		RawPayload: "INSERT INTO orders (id) VALUES (1)", NormalizedPayload: "INSERT INTO orders (id) VALUES (1)",
	})
	if err != nil {
		t.Fatalf("CreatePending: %v", err)
	}
	if _, err := srv.approval.Approve(ticket.ID, "admin", "ok"); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	disabled := false
	w = doJSON(h, http.MethodPut, "/api/v1/admin/policies/"+polID, jwt, map[string]any{"enabled": disabled})
	if w.Code != http.StatusOK {
		t.Fatalf("disable policy: %d %s", w.Code, w.Body.String())
	}
	var reloadT db.ApprovalRequest
	_ = srv.gdb.First(&reloadT, "id = ?", ticket.ID).Error
	if reloadT.Status != "expired" {
		t.Fatalf("#04 expected approved ticket expired on policy disable, got %q", reloadT.Status)
	}

	// #05: Re-enabling a previously disabled policy when sync fails calls compensating mysqlDropper
	// and persists PendingMySQLCleanup if dropper also fails.
	dropCalls.Store(0)
	syncFail.Store(true)
	dropFail.Store(true)
	enabled := true
	w = doJSON(h, http.MethodPut, "/api/v1/admin/policies/"+polID, jwt, map[string]any{"enabled": enabled})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on failed re-enable sync, got %d %s", w.Code, w.Body.String())
	}
	if dropCalls.Load() != 1 {
		t.Fatalf("#05 expected 1 compensating dropper call, got %d", dropCalls.Load())
	}
	// #25: Verify cleanup task persisted, retried after recovery, and removed.
	w = doJSON(h, http.MethodGet, "/api/v1/admin/mysql-cleanups", jwt, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("list cleanups: %d %s", w.Code, w.Body.String())
	}
	var clResp struct{ Items []db.PendingMySQLCleanup }
	_ = json.Unmarshal(w.Body.Bytes(), &clResp)
	if len(clResp.Items) != 1 {
		t.Fatalf("#25 expected 1 pending cleanup row, got %d", len(clResp.Items))
	}
	dropFail.Store(false)
	w = doJSON(h, http.MethodPost, "/api/v1/admin/mysql-cleanups/"+clResp.Items[0].ID+"/retry", jwt, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("#25 retry cleanup: %d %s", w.Code, w.Body.String())
	}
	var remaining int64
	srv.gdb.Model(&db.PendingMySQLCleanup{}).Count(&remaining)
	if remaining != 0 {
		t.Fatalf("#25 expected 0 remaining cleanups after successful retry, got %d", remaining)
	}

	// #43: Pure-write policy fails BEFORE consuming approval ticket if RW credentials are missing.
	syncFail.Store(false)
	w = doJSON(h, http.MethodPut, "/api/v1/admin/policies/"+polID, jwt, map[string]any{
		"enabled":    true,
		"rules_json": `{"allowed_databases":["demo"],"allowed_statements":[],"approval_statements":["INSERT"]}`,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("re-enable pure write policy: %d %s", w.Code, w.Body.String())
	}
	// Preserve the working credential for the independent DELETE/PUT case below.
	var beforeWipe db.Policy
	if err := srv.gdb.First(&beforeWipe, "id = ?", polID).Error; err != nil {
		t.Fatal(err)
	}
	// Wipe provisioned secret to simulate missing RW account while policy stays enabled.
	srv.gdb.Model(&db.Policy{}).Where("id = ?", polID).Update("provisioned_secret_enc", "")
	rwTicket, _ := srv.approval.CreatePending(approval.CreateParams{
		TraceID: "tr-43", AgentID: ag.Item.ID, AgentName: ag.Item.Name,
		TargetType: "mysql", TargetID: mi.Item.ID, TargetName: mi.Item.Name,
		ActionType: "mysql_query", EnvFingerprint: fmt.Sprintf("%s:%d/%s|pol:%s", mi.Item.Host, mi.Item.Port, mi.Item.DefaultDB, polID),
		RawPayload: "INSERT INTO orders (id) VALUES (9)", NormalizedPayload: "INSERT INTO orders (id) VALUES (9)",
	})
	_, _ = srv.approval.Approve(rwTicket.ID, "admin", "ok")
	qResp, err := srv.gw.MySQLQuery(context.Background(), &ag.Item, service.MySQLQueryInput{
		Instance: mi.Item.Name, SQL: "INSERT INTO orders (id) VALUES (9)", ApprovalID: rwTicket.ID,
	})
	if err != nil || qResp.Status != "error" {
		t.Fatalf("expected missing RW creds error, got resp=%+v err=%v", qResp, err)
	}
	var rwAfter db.ApprovalRequest
	_ = srv.gdb.First(&rwAfter, "id = ?", rwTicket.ID).Error
	if rwAfter.Status != "approved" {
		t.Fatalf("#43 expected approval ticket NOT consumed on missing credentials, got %q", rwAfter.Status)
	}

	// Missing account identity must not trigger a guessed deletion.
	if w := doJSON(h, http.MethodDelete, "/api/v1/admin/policies/"+polID, jwt, nil); w.Code != http.StatusConflict {
		t.Fatalf("expected unverified cleanup to stop: %d", w.Code)
	}
	if err := srv.gdb.Model(&db.Policy{}).Where("id = ?", polID).Update("provisioned_secret_enc", beforeWipe.ProvisionedSecretEnc).Error; err != nil {
		t.Fatal(err)
	}
	// #06: Delayed PUT /policies/:id after DELETE returns 404.
	w = doJSON(h, http.MethodDelete, "/api/v1/admin/policies/"+polID, jwt, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("delete policy: %d %s", w.Code, w.Body.String())
	}
	w = doJSON(h, http.MethodPut, "/api/v1/admin/policies/"+polID, jwt, map[string]any{"enabled": true})
	if w.Code != http.StatusNotFound {
		t.Fatalf("#06 expected 404 updating deleted policy, got %d %s", w.Code, w.Body.String())
	}

	// #29: trust-fingerprint requires expected_config_version (400 if missing) and rejects stale version (409).
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
		"name": "fp-host", "env": "dev", "host": "10.2.0.1", "port": 22,
		"admin_user": "root", "auth_type": "password", "secret": map[string]string{"admin_password": "pw"},
	})
	var fh struct{ Item db.SSHHost }
	_ = json.Unmarshal(w.Body.Bytes(), &fh)
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/"+fh.Item.ID+"/trust-fingerprint", jwt, map[string]any{
		"fingerprint": "SHA256:MissingVer",
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("#29 expected 400 when expected_config_version missing, got %d %s", w.Code, w.Body.String())
	}
	staleTime := fh.Item.UpdatedAt.Add(-time.Minute).Format(time.RFC3339Nano)
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/"+fh.Item.ID+"/trust-fingerprint", jwt, map[string]any{
		"fingerprint": "SHA256:StaleFP", "expected_config_version": fh.Item.ConfigVersion + 10, "expected_updated_at": staleTime,
	})
	if w.Code != http.StatusConflict {
		t.Fatalf("#29 expected 409 for stale expected_config_version, got %d %s", w.Code, w.Body.String())
	}
	var fhCheck db.SSHHost
	_ = srv.gdb.First(&fhCheck, "id = ?", fh.Item.ID).Error
	if fhCheck.HostKeyFP != "" {
		t.Fatalf("#29 expected host_key_fp untouched on 409, got %q", fhCheck.HostKeyFP)
	}

	// #12: Duplicate SSH endpoint rejected with 409.
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
		"name": "fp-host-dup", "env": "dev", "host": "10.2.0.1", "port": 22,
		"admin_user": "root", "auth_type": "password", "secret": map[string]string{"admin_password": "pw"},
	})
	if w.Code != http.StatusConflict {
		t.Fatalf("#12 expected 409 on duplicate SSH endpoint, got %d %s", w.Code, w.Body.String())
	}

	// #23: Paginated approvals response returns total, limit, offset.
	w = doJSON(h, http.MethodGet, "/api/v1/admin/approvals?status=all&limit=1&offset=0", jwt, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("#23 listApprovals: %d %s", w.Code, w.Body.String())
	}
	var apPage struct {
		Items []db.ApprovalRequest `json:"items"`
		Total int64                `json:"total"`
		Limit int                  `json:"limit"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &apPage)
	if len(apPage.Items) != 1 || apPage.Total < 2 || apPage.Limit != 1 {
		t.Fatalf("#23 unexpected paginated approvals response: len=%d total=%d limit=%d", len(apPage.Items), apPage.Total, apPage.Limit)
	}

	// #37: Concurrent upgrade-outdated skips host whose version updated to >= latest before lock acquisition.
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
		"name": "up-1", "env": "dev", "host": "10.3.0.1", "port": 22,
		"admin_user": "root", "auth_type": "password", "secret": map[string]string{"admin_password": "pw"},
	})
	var h1 struct{ Item db.SSHHost }
	_ = json.Unmarshal(w.Body.Bytes(), &h1)
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
		"name": "up-2", "env": "dev", "host": "10.3.0.2", "port": 22,
		"admin_user": "root", "auth_type": "password", "secret": map[string]string{"admin_password": "pw"},
	})
	var h2 struct{ Item db.SSHHost }
	_ = json.Unmarshal(w.Body.Bytes(), &h2)
	for _, id := range []string{h1.Item.ID, h2.Item.ID} {
		srv.gdb.Model(&db.SSHHost{}).Where("id = ?", id).Updates(map[string]any{
			"ready": true, "host_key_fp": "SHA256:FP", "runner_version": "1.0.0", "landlock_abi": 3,
		})
	}
	var upCalls []string
	var upMu sync.Mutex
	srv.sshProvisioner = func(_ context.Context, host *db.SSHHost, _ *db.SSHHostSecret, _ func(string) ([]byte, error)) (*provision.SSHProvisionResult, error) {
		upMu.Lock()
		upCalls = append(upCalls, host.ID)
		upMu.Unlock()
		// Simulate the OTHER host updating to 9.9.9 while waiting in queue.
		otherID := h2.Item.ID
		if host.ID == h2.Item.ID {
			otherID = h1.Item.ID
		}
		srv.gdb.Model(&db.SSHHost{}).Where("id = ?", otherID).Update("runner_version", "9.9.9")
		return &provision.SSHProvisionResult{
			Arch: "amd64", LandlockABI: 3, RunnerVersion: landlock.RunnerVersion,
			ExecUser: "agw_exec", RunnerPath: "/usr/local/bin/gw-runner", Message: "ok",
		}, nil
	}
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/upgrade-outdated", jwt, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("#37 upgrade-outdated: %d %s", w.Code, w.Body.String())
	}
	if len(upCalls) != 1 {
		t.Fatalf("#37 expected only 1 host upgraded (other skipped after re-check), got %d (%v)", len(upCalls), upCalls)
	}

	// #47: Retrying a stale PendingMySQLCleanup while the same policy is active on the same DB MUST return 409 without dropping.
	w = doJSON(h, http.MethodPost, "/api/v1/admin/policies", jwt, map[string]any{
		"agent_id": ag.Item.ID, "target_type": "mysql", "target_id": mi.Item.ID,
		"enabled": true, "preset": "mysql_ro",
		"rules_json": `{"allowed_databases":["demo"],"allowed_statements":["SELECT"]}`,
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("#47 create active policy: %d %s", w.Code, w.Body.String())
	}
	var p47 struct{ Item db.Policy }
	_ = json.Unmarshal(w.Body.Bytes(), &p47)
	ro47, rw47 := provision.PolicyMySQLUserNames(p47.Item.ID)
	if err := srv.recordPendingMySQLCleanup(&mi.Item, "pw", p47.Item.ID, "old fail", ro47, rw47); err != nil {
		t.Fatalf("#47 recordPendingMySQLCleanup: %v", err)
	}
	var cl47 db.PendingMySQLCleanup
	_ = srv.gdb.First(&cl47, "policy_id = ?", p47.Item.ID).Error
	dropCalls.Store(0)
	w = doJSON(h, http.MethodPost, "/api/v1/admin/mysql-cleanups/"+cl47.ID+"/retry", jwt, nil)
	if w.Code != http.StatusConflict || dropCalls.Load() != 0 {
		t.Fatalf("#47 expected 409 and 0 drop calls for active policy cleanup retry, got code=%d drops=%d body=%s", w.Code, dropCalls.Load(), w.Body.String())
	}

	// #05: Modifying an already-provisioned MySQL policy when sync fails triggers best-effort restore of previous grants.
	var syncCalls atomic.Int32
	srv.mysqlSyncer = func(_ context.Context, _ *db.MySQLInstance, _ string, polID string, rules policy.MySQLRules, _ *db.MySQLProvisionedSecret) (*db.MySQLProvisionedSecret, error) {
		n := syncCalls.Add(1)
		if n == 1 {
			return nil, errors.New("simulated new grant failure")
		}
		ro, rw := provision.PolicyMySQLUserNames(polID)
		return &db.MySQLProvisionedSecret{ROUser: ro, ROPass: "ro-pw", RWUser: rw, RWPass: "rw-pw"}, nil
	}
	w = doJSON(h, http.MethodPut, "/api/v1/admin/policies/"+p47.Item.ID, jwt, map[string]any{
		"enabled":    true,
		"rules_json": `{"allowed_databases":["demo"],"allowed_statements":["SELECT","INSERT"]}`,
	})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "已自动恢复原 MySQL 账号权限") || syncCalls.Load() != 2 {
		t.Fatalf("#05 expected 400 with automatic restore call, got code=%d calls=%d body=%s", w.Code, syncCalls.Load(), w.Body.String())
	}

	// #25 & #06: When PendingMySQLCleanup persistence fails, forced delete MUST set cleanup_persist_failed=true and NOT claim queued.
	dropFail.Store(true)
	cbCreateErr := srv.gdb.Callback().Create().Before("gorm:create").Register("fail_pending_cleanup_c", func(tx *gorm.DB) {
		if tx.Statement.Schema != nil && tx.Statement.Schema.Table == "pending_my_sql_cleanups" {
			tx.AddError(errors.New("disk full"))
		}
	})
	if cbCreateErr != nil {
		t.Fatalf("register create callback: %v", cbCreateErr)
	}
	cbUpdateErr := srv.gdb.Callback().Update().Before("gorm:update").Register("fail_pending_cleanup_u", func(tx *gorm.DB) {
		if tx.Statement.Schema != nil && tx.Statement.Schema.Table == "pending_my_sql_cleanups" {
			tx.AddError(errors.New("disk full"))
		}
	})
	if cbUpdateErr != nil {
		t.Fatalf("register update callback: %v", cbUpdateErr)
	}
	defer srv.gdb.Callback().Create().Remove("fail_pending_cleanup_c")
	defer srv.gdb.Callback().Update().Remove("fail_pending_cleanup_u")
	w = doJSON(h, http.MethodDelete, "/api/v1/admin/policies/"+p47.Item.ID+"?force=true", jwt, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"cleanup_persist_failed":true`) || strings.Contains(w.Body.String(), "已加入待清理队列") {
		t.Fatalf("#25 expected cleanup_persist_failed=true and no false queued message, got %d %s", w.Code, w.Body.String())
	}

	// #31: Same-timestamp edit increments config_version on MySQLInstance.
	var miBefore, miAfter db.MySQLInstance
	_ = srv.gdb.First(&miBefore, "id = ?", mi.Item.ID).Error
	w = doJSON(h, http.MethodPut, "/api/v1/admin/mysql-instances/"+mi.Item.ID, jwt, map[string]any{
		"name": miBefore.Name, "env": miBefore.Env, "host": miBefore.Host, "port": miBefore.Port,
		"admin_user": miBefore.AdminUser, "default_db": "demo2", "description": "changed db",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("#31 update mysql instance: %d %s", w.Code, w.Body.String())
	}
	_ = srv.gdb.First(&miAfter, "id = ?", mi.Item.ID).Error
	if miAfter.ConfigVersion <= miBefore.ConfigVersion {
		t.Fatalf("#31 expected config_version incremented, before=%d after=%d", miBefore.ConfigVersion, miAfter.ConfigVersion)
	}
}

func TestReview0914FixesIntegration(t *testing.T) {
	srv, h, jwt := setupTestServer(t)

	var dropCalls atomic.Int32
	var syncFail atomic.Bool
	var restoreFail atomic.Bool
	var partialDrop atomic.Bool
	var dropFailAll atomic.Bool

	srv.mysqlSyncer = func(_ context.Context, _ *db.MySQLInstance, _ string, polID string, _ policy.MySQLRules, _ *db.MySQLProvisionedSecret) (*db.MySQLProvisionedSecret, error) {
		if syncFail.Load() {
			return nil, errors.New("sync failed")
		}
		if restoreFail.Load() {
			return nil, errors.New("restore failed")
		}
		ro, rw := provision.PolicyMySQLUserNames(polID)
		return &db.MySQLProvisionedSecret{ROUser: ro, ROPass: "ro-pw", RWUser: rw, RWPass: "rw-pw"}, nil
	}
	srv.mysqlDropper = func(_ context.Context, _ *db.MySQLInstance, _ string, polID string) error {
		dropCalls.Add(1)
		if partialDrop.Load() {
			ro, rw := provision.PolicyMySQLUserNames(polID)
			return &provision.MySQLDropError{FailedRO: false, FailedRW: true, ROUser: ro, RWUser: rw, Err: errors.New("rw drop failed")}
		}
		if dropFailAll.Load() {
			return errors.New("remote unreachable")
		}
		return nil
	}

	w := doJSON(h, http.MethodPost, "/api/v1/admin/agents", jwt, map[string]any{"name": "r0914-agent"})
	var ag struct{ Item db.Agent }
	_ = json.Unmarshal(w.Body.Bytes(), &ag)
	w = doJSON(h, http.MethodPost, "/api/v1/admin/mysql-instances", jwt, map[string]any{
		"name": "r0914-db", "env": "dev", "host": "10.9.0.1", "port": 3306,
		"admin_user": "root", "default_db": "demo", "secret": map[string]string{"admin_password": "pw"},
	})
	var mi struct{ Item db.MySQLInstance }
	_ = json.Unmarshal(w.Body.Bytes(), &mi)
	srv.gdb.Model(&db.MySQLInstance{}).Where("id = ?", mi.Item.ID).Update("ready", true)

	w = doJSON(h, http.MethodPost, "/api/v1/admin/policies", jwt, map[string]any{
		"agent_id": ag.Item.ID, "target_type": "mysql", "target_id": mi.Item.ID,
		"enabled": true, "preset": "mysql_ro", "rules_json": `{"allowed_databases":["demo"],"allowed_statements":["SELECT"]}`,
	})
	var pol struct{ Item db.Policy }
	_ = json.Unmarshal(w.Body.Bytes(), &pol)

	// #47: Cross-DB change (demo -> second) with failed drop, re-enable on second, then retry stale demo cleanup MUST return 409 with 0 drops.
	dropFailAll.Store(true)
	w = doJSON(h, http.MethodPut, "/api/v1/admin/mysql-instances/"+mi.Item.ID, jwt, map[string]any{
		"name": mi.Item.Name, "env": mi.Item.Env, "host": mi.Item.Host, "port": mi.Item.Port,
		"admin_user": mi.Item.AdminUser, "default_db": "second",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("#47 change default_db: %d %s", w.Code, w.Body.String())
	}
	srv.gdb.Model(&db.MySQLInstance{}).Where("id = ?", mi.Item.ID).Update("ready", true)
	w = doJSON(h, http.MethodPut, "/api/v1/admin/policies/"+pol.Item.ID, jwt, map[string]any{"enabled": true, "rules_json": `{"allowed_databases":["second"],"allowed_statements":["SELECT"]}`})
	if w.Code != http.StatusOK {
		t.Fatalf("#47 re-enable on second db: %d %s", w.Code, w.Body.String())
	}
	var staleCount int64
	srv.gdb.Model(&db.PendingMySQLCleanup{}).Where("policy_id = ?", pol.Item.ID).Count(&staleCount)
	if staleCount != 0 {
		t.Fatalf("#47 expected stale demo cleanup cleared on re-enable on second db, got %d", staleCount)
	}
	// Even if a stale cleanup row exists manually, retry MUST block with 409 and 0 drop calls.
	oldDemoInst := mi.Item
	oldDemoInst.DefaultDB = "demo"
	oldRO, oldRW := provision.PolicyMySQLUserNames(pol.Item.ID)
	if err := srv.recordPendingMySQLCleanup(&oldDemoInst, "pw", pol.Item.ID, "stale", oldRO, oldRW); err != nil {
		t.Fatalf("#47 seed stale cleanup: %v", err)
	}
	var cl db.PendingMySQLCleanup
	_ = srv.gdb.First(&cl, "policy_id = ?", pol.Item.ID).Error
	dropCalls.Store(0)
	w = doJSON(h, http.MethodPost, "/api/v1/admin/mysql-cleanups/"+cl.ID+"/retry", jwt, nil)
	if w.Code != http.StatusConflict || dropCalls.Load() != 0 {
		t.Fatalf("#47 expected cross-db stale cleanup blocked (409, 0 drops), got %d drops=%d %s", w.Code, dropCalls.Load(), w.Body.String())
	}

	// #05: Consecutive sync failure + restore failure disables the policy locally and returns restore_failed=true.
	syncFail.Store(true)
	restoreFail.Store(true)
	w = doJSON(h, http.MethodPut, "/api/v1/admin/policies/"+pol.Item.ID, jwt, map[string]any{
		"enabled": true, "rules_json": `{"allowed_databases":["second"],"allowed_statements":["SELECT","INSERT"]}`,
	})
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), `"restore_failed":true`) || !strings.Contains(w.Body.String(), `"policy_disabled":true`) {
		t.Fatalf("#05 expected 500 restore_failed+policy_disabled, got %d %s", w.Code, w.Body.String())
	}
	var pCheck db.Policy
	_ = srv.gdb.First(&pCheck, "id = ?", pol.Item.ID).Error
	if pCheck.Enabled {
		t.Fatal("#05 expected policy disabled after restore failure")
	}

	// #06: Non-force partial drop where restore also fails MUST disable the local policy.
	syncFail.Store(false)
	restoreFail.Store(false)
	w = doJSON(h, http.MethodPut, "/api/v1/admin/policies/"+pol.Item.ID, jwt, map[string]any{"enabled": true})
	if w.Code != http.StatusOK {
		t.Fatalf("#06 re-enable: %d %s", w.Code, w.Body.String())
	}
	partialDrop.Store(true)
	restoreFail.Store(true)
	w = doJSON(h, http.MethodDelete, "/api/v1/admin/policies/"+pol.Item.ID, jwt, nil)
	if w.Code != http.StatusConflict {
		t.Fatalf("#06 expected 409 on partial drop, got %d %s", w.Code, w.Body.String())
	}
	_ = srv.gdb.First(&pCheck, "id = ?", pol.Item.ID).Error
	if pCheck.Enabled {
		t.Fatal("#06 expected local policy paused after partial drop + restore failure")
	}

	// #25: Force-disable when drop fails AND cleanup persistence fails returns cleanup_persist_failed=true.
	partialDrop.Store(false)
	restoreFail.Store(false)
	dropFailAll.Store(true)
	w = doJSON(h, http.MethodPut, "/api/v1/admin/policies/"+pol.Item.ID, jwt, map[string]any{"enabled": true})
	if w.Code != http.StatusOK {
		t.Fatalf("#25 re-enable: %d %s", w.Code, w.Body.String())
	}
	_ = srv.gdb.Callback().Create().Before("gorm:create").Register("f0914_c", func(tx *gorm.DB) {
		if tx.Statement.Schema != nil && tx.Statement.Schema.Table == "pending_my_sql_cleanups" {
			tx.AddError(errors.New("disk full"))
		}
	})
	_ = srv.gdb.Callback().Update().Before("gorm:update").Register("f0914_u", func(tx *gorm.DB) {
		if tx.Statement.Schema != nil && tx.Statement.Schema.Table == "pending_my_sql_cleanups" {
			tx.AddError(errors.New("disk full"))
		}
	})
	defer srv.gdb.Callback().Create().Remove("f0914_c")
	defer srv.gdb.Callback().Update().Remove("f0914_u")
	w = doJSON(h, http.MethodPut, "/api/v1/admin/policies/"+pol.Item.ID+"?force=true", jwt, map[string]any{"enabled": false})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"cleanup_persist_failed":true`) {
		t.Fatalf("#25 expected cleanup_persist_failed=true on force-disable, got %d %s", w.Code, w.Body.String())
	}

	// #38 & #49: ErrExecUserSecurityFailed demotes ready=true host and bumps config_version.
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
		"name": "sec-ssh", "env": "dev", "host": "10.9.9.1", "port": 22,
		"admin_user": "root", "auth_type": "password", "secret": map[string]string{"admin_password": "pw"},
	})
	var sh struct{ Item db.SSHHost }
	_ = json.Unmarshal(w.Body.Bytes(), &sh)
	srv.gdb.Model(&db.SSHHost{}).Where("id = ?", sh.Item.ID).Updates(map[string]any{
		"ready": true, "host_key_fp": "SHA256:FP", "runner_version": "1.0.0", "landlock_abi": 3, "config_version": 5,
	})
	srv.sshProvisioner = func(_ context.Context, _ *db.SSHHost, _ *db.SSHHostSecret, _ func(string) ([]byte, error)) (*provision.SSHProvisionResult, error) {
		return nil, fmt.Errorf("%w: sudo -n succeeded", provision.ErrExecUserSecurityFailed)
	}
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/"+sh.Item.ID+"/provision", jwt, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("#38 provision: %d %s", w.Code, w.Body.String())
	}
	var shAfter db.SSHHost
	_ = srv.gdb.First(&shAfter, "id = ?", sh.Item.ID).Error
	if shAfter.Ready || shAfter.LastCheckStatus != "security_error" || shAfter.ConfigVersion <= 5 {
		t.Fatalf("#38/#49 expected ready=false, security_error, config_version>5; got ready=%v status=%q ver=%d", shAfter.Ready, shAfter.LastCheckStatus, shAfter.ConfigVersion)
	}

	// #12: Deleting SSH host with HostKeyFP set and corrupted SecretEnc still warns admin.
	srv.gdb.Model(&db.SSHHost{}).Where("id = ?", sh.Item.ID).Update("secret_enc", "corrupted-ciphertext")
	w = doJSON(h, http.MethodDelete, "/api/v1/admin/ssh-hosts/"+sh.Item.ID, jwt, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "cleanup_warning") {
		t.Fatalf("#12 expected cleanup_warning on undecryptable secret delete, got %d %s", w.Code, w.Body.String())
	}
}

func TestReview0942FixesIntegration(t *testing.T) {
	srv, h, jwt := setupTestServer(t)

	// --- #49: Concurrent checkSSHHostRunner serializes and low-ABI demotion bumps config_version ---
	w := doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
		"name": "r0942-ssh", "env": "dev", "host": "10.42.0.1", "port": 22,
		"admin_user": "root", "auth_type": "password", "secret": map[string]string{"admin_password": "pw"},
	})
	var sh49 struct{ Item db.SSHHost }
	_ = json.Unmarshal(w.Body.Bytes(), &sh49)
	srv.gdb.Model(&db.SSHHost{}).Where("id = ?", sh49.Item.ID).Updates(map[string]any{
		"ready": true, "host_key_fp": "SHA256:FP49", "runner_version": landlock.RunnerVersion, "landlock_abi": 3, "config_version": 10,
	})
	var checkSeq atomic.Int32
	srv.sshRunnerChecker = func(_ context.Context, _ *db.SSHHost, _ *db.SSHHostSecret) (*landlock.CheckResult, error) {
		n := checkSeq.Add(1)
		if n == 1 {
			return &landlock.CheckResult{Supported: true, ABIVersion: 2, Version: landlock.RunnerVersion}, nil
		}
		return &landlock.CheckResult{Supported: true, ABIVersion: 3, Version: landlock.RunnerVersion}, nil
	}
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/"+sh49.Item.ID+"/check-runner", jwt, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("#49 first check-runner: %d %s", w.Code, w.Body.String())
	}
	var shAfter49 db.SSHHost
	_ = srv.gdb.First(&shAfter49, "id = ?", sh49.Item.ID).Error
	if shAfter49.Ready || shAfter49.ConfigVersion <= 10 {
		t.Fatalf("#49 expected ready=false and config_version>10 on low ABI, got ready=%v ver=%d", shAfter49.Ready, shAfter49.ConfigVersion)
	}
	// Second check seeing ABI 3 must NOT promote host back to ready=true.
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/"+sh49.Item.ID+"/check-runner", jwt, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("#49 second check-runner: %d %s", w.Code, w.Body.String())
	}
	_ = srv.gdb.First(&shAfter49, "id = ?", sh49.Item.ID).Error
	if shAfter49.Ready {
		t.Fatal("#49 ABI 3 check must not promote demoted host back to ready=true")
	}

	// --- #12: Two SSHHost records sharing (host, port, runner_path) with different exec_user serialize on provision ---
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
		"name": "r0942-shared-1", "env": "dev", "host": "10.42.1.1", "port": 22,
		"admin_user": "root", "exec_user": "agw_u1", "runner_path": "/usr/local/bin/gw-runner",
		"auth_type": "password", "secret": map[string]string{"admin_password": "pw"},
	})
	var shA struct{ Item db.SSHHost }
	_ = json.Unmarshal(w.Body.Bytes(), &shA)
	w = doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts", jwt, map[string]any{
		"name": "r0942-shared-2", "env": "dev", "host": "10.42.1.1", "port": 22,
		"admin_user": "root", "exec_user": "agw_u2", "runner_path": "/usr/local/./bin/gw-runner",
		"auth_type": "password", "secret": map[string]string{"admin_password": "pw"},
	})
	var shB struct{ Item db.SSHHost }
	_ = json.Unmarshal(w.Body.Bytes(), &shB)
	var curConc, maxConc, visits atomic.Int32
	srv.sshProvisioner = func(_ context.Context, target *db.SSHHost, _ *db.SSHHostSecret, _ func(string) ([]byte, error)) (*provision.SSHProvisionResult, error) {
		visits.Add(1)
		c := curConc.Add(1)
		for {
			prev := maxConc.Load()
			if c <= prev || maxConc.CompareAndSwap(prev, c) {
				break
			}
		}
		time.Sleep(60 * time.Millisecond)
		curConc.Add(-1)
		return &provision.SSHProvisionResult{
			Arch: "amd64", LandlockABI: 3, RunnerVersion: landlock.RunnerVersion,
			ExecUser: target.ExecUser, RunnerPath: target.RunnerPath, Message: "ok",
		}, nil
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if w := doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/"+shA.Item.ID+"/provision", jwt, nil); w.Code != http.StatusOK {
			t.Errorf("first provision: %d", w.Code)
		}
	}()
	go func() {
		defer wg.Done()
		if w := doJSON(h, http.MethodPost, "/api/v1/admin/ssh-hosts/"+shB.Item.ID+"/provision", jwt, nil); w.Code != http.StatusOK {
			t.Errorf("second provision: %d", w.Code)
		}
	}()
	wg.Wait()
	if maxConc.Load() != 1 || visits.Load() != 2 {
		t.Fatalf("#12 expected shared runner_path provisioning serialized (maxConc=1), got %d", maxConc.Load())
	}

	// #12: DB read failure during DELETE /ssh-hosts/:id returns 500 and keeps the record.
	_ = srv.gdb.Callback().Query().Before("gorm:query").Register("fail_ssh_query_del", func(tx *gorm.DB) {
		if tx.Statement.Schema != nil && tx.Statement.Schema.Table == "ssh_hosts" {
			tx.AddError(errors.New("db read error"))
		}
	})
	w = doJSON(h, http.MethodDelete, "/api/v1/admin/ssh-hosts/"+shA.Item.ID, jwt, nil)
	_ = srv.gdb.Callback().Query().Remove("fail_ssh_query_del")
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("#12 expected 500 on DB read error during deleteSSHHost, got %d %s", w.Code, w.Body.String())
	}
	var stillThere db.SSHHost
	if err := srv.gdb.First(&stillThere, "id = ?", shA.Item.ID).Error; err != nil {
		t.Fatalf("#12 ssh host should not be deleted on query error: %v", err)
	}

	// --- Setup Agent & MySQL instance for #05, #06, #25, #47 ---
	w = doJSON(h, http.MethodPost, "/api/v1/admin/agents", jwt, map[string]any{"name": "r0942-agent"})
	var ag struct{ Item db.Agent }
	_ = json.Unmarshal(w.Body.Bytes(), &ag)
	w = doJSON(h, http.MethodPost, "/api/v1/admin/mysql-instances", jwt, map[string]any{
		"name": "r0942-db", "env": "dev", "host": "db-a.local", "port": 3306,
		"admin_user": "root", "default_db": "demo", "secret": map[string]string{"admin_password": "pw"},
	})
	var mi struct{ Item db.MySQLInstance }
	_ = json.Unmarshal(w.Body.Bytes(), &mi)
	srv.gdb.Model(&db.MySQLInstance{}).Where("id = ?", mi.Item.ID).Update("ready", true)

	var (
		syncCalls    atomic.Int32
		syncFail     atomic.Bool
		restoreFail  atomic.Bool
		lastDropList []string
		dropMu       sync.Mutex
		userDropErr  error
	)
	srv.mysqlDropper = nil
	srv.mysqlUserDropper = func(_ context.Context, _ *db.MySQLInstance, _ string, users []string) error {
		dropMu.Lock()
		lastDropList = append([]string(nil), users...)
		dropMu.Unlock()
		return userDropErr
	}
	srv.mysqlSyncer = func(_ context.Context, _ *db.MySQLInstance, _ string, polID string, _ policy.MySQLRules, existing *db.MySQLProvisionedSecret) (*db.MySQLProvisionedSecret, error) {
		n := syncCalls.Add(1)
		if syncFail.Load() && n == 1 {
			return nil, errors.New("sync boom")
		}
		if restoreFail.Load() {
			return nil, errors.New("restore boom")
		}
		// A fresh plan carries names but has no issued credentials yet.
		if existing != nil && (existing.ROPass != "" || existing.RWPass != "") {
			return existing, nil
		}
		ro, rw := provision.PolicyMySQLUserNames(polID)
		return &db.MySQLProvisionedSecret{ROUser: ro + "_2222", ROPass: "p1", RWUser: rw + "_2222", RWPass: "p2"}, nil
	}

	w = doJSON(h, http.MethodPost, "/api/v1/admin/policies", jwt, map[string]any{
		"agent_id": ag.Item.ID, "target_type": "mysql", "target_id": mi.Item.ID,
		"enabled": true, "preset": "mysql_ro", "rules_json": `{"allowed_databases":["demo"],"allowed_statements":["SELECT"]}`,
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create policy: %d %s", w.Code, w.Body.String())
	}
	var pol struct{ Item db.Policy }
	_ = json.Unmarshal(w.Body.Bytes(), &pol)

	ticket, err := srv.approval.CreatePending(approval.CreateParams{
		AgentID: ag.Item.ID, TargetType: "mysql", TargetID: mi.Item.ID, ActionType: "mysql_query", NormalizedPayload: "sample",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.approval.Approve(ticket.ID, "tester", ""); err != nil {
		t.Fatal(err)
	}

	// --- #05: Approval-update failure during broken-grant pause falls back to standalone policy disable + AuditLog ---
	syncCalls.Store(0)
	syncFail.Store(true)
	restoreFail.Store(true)
	_ = srv.gdb.Callback().Update().Before("gorm:update").Register("fail_approval_upd_05", func(tx *gorm.DB) {
		if tx.Statement.Schema != nil && tx.Statement.Schema.Table == "approval_requests" {
			tx.AddError(errors.New("approval table locked"))
		}
	})
	w = doJSON(h, http.MethodPut, "/api/v1/admin/policies/"+pol.Item.ID, jwt, map[string]any{
		"enabled": true, "rules_json": `{"allowed_databases":["demo"],"allowed_statements":["SELECT","INSERT"]}`,
	})
	_ = srv.gdb.Callback().Update().Remove("fail_approval_upd_05")
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), `"policy_disabled":true`) {
		t.Fatalf("#05 fallback pause expected 500 policy_disabled=true, got %d %s", w.Code, w.Body.String())
	}
	var pCheck db.Policy
	_ = srv.gdb.First(&pCheck, "id = ?", pol.Item.ID).Error
	if pCheck.Enabled {
		t.Fatal("#05 policy should have been disabled via standalone fallback")
	}
	var recAuditCount int64
	srv.gdb.Model(&db.AuditLog{}).Where("action_type = 'policy_recovery' AND raw_input = ?", pol.Item.ID).Count(&recAuditCount)
	if recAuditCount == 0 {
		t.Fatal("#05 expected policy_recovery AuditLog record")
	}

	// Re-enable for next #05 case: policies UPDATE itself fails -> response MUST say policy_disabled=false.
	syncFail.Store(false)
	restoreFail.Store(false)
	w = doJSON(h, http.MethodPut, "/api/v1/admin/policies/"+pol.Item.ID, jwt, map[string]any{"enabled": true})
	if w.Code != http.StatusOK {
		t.Fatalf("#05 re-enable: %d %s", w.Code, w.Body.String())
	}
	if err := srv.gdb.First(ticket, "id = ?", ticket.ID).Error; err != nil || ticket.Status != "expired" {
		t.Fatalf("stale approval after fallback: %q err=%v", ticket.Status, err)
	}
	syncCalls.Store(0)
	syncFail.Store(true)
	restoreFail.Store(true)
	_ = srv.gdb.Callback().Update().Before("gorm:update").Register("fail_policy_upd_05", func(tx *gorm.DB) {
		if tx.Statement.Schema != nil && tx.Statement.Schema.Table == "policies" {
			tx.AddError(errors.New("policies table locked"))
		}
	})
	w = doJSON(h, http.MethodPut, "/api/v1/admin/policies/"+pol.Item.ID, jwt, map[string]any{
		"enabled": true, "rules_json": `{"allowed_databases":["demo"],"allowed_statements":["SELECT","INSERT"]}`,
	})
	_ = srv.gdb.Callback().Update().Remove("fail_policy_upd_05")
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), `"policy_disabled":false`) {
		t.Fatalf("#05 expected truthful policy_disabled=false when DB update fails, got %d %s", w.Code, w.Body.String())
	}

	restarted := service.NewGateway(srv.gdb, srv.cipher, srv.approval)
	if targets, err := restarted.ListInstances(&ag.Item); err != nil || len(targets) != 0 {
		t.Fatalf("failed pause must prevent dispatch after restart: %v %v", targets, err)
	}

	// --- #06: Disabling policy succeeds remotely then local DB transaction fails -> restore MUST be called ---
	syncFail.Store(false)
	restoreFail.Store(false)
	userDropErr = nil
	syncCalls.Store(0)
	_ = srv.gdb.Callback().Update().Before("gorm:update").Register("fail_disable_local_06", func(tx *gorm.DB) {
		if tx.Statement.Schema != nil && tx.Statement.Schema.Table == "policies" {
			tx.AddError(errors.New("local disable failed"))
		}
	})
	w = doJSON(h, http.MethodPut, "/api/v1/admin/policies/"+pol.Item.ID, jwt, map[string]any{"enabled": false})
	_ = srv.gdb.Callback().Update().Remove("fail_disable_local_06")
	if w.Code != http.StatusInternalServerError || syncCalls.Load() != 1 || !strings.Contains(w.Body.String(), "已自动恢复原 MySQL 账号权限") {
		t.Fatalf("#06 expected restore call on disable local DB failure, got code=%d syncCalls=%d body=%s", w.Code, syncCalls.Load(), w.Body.String())
	}

	// #06: deletePolicy remote drop succeeds then local delete fails -> restore MUST be called.
	syncCalls.Store(0)
	_ = srv.gdb.Callback().Delete().Before("gorm:delete").Register("fail_del_pol_06", func(tx *gorm.DB) {
		if tx.Statement.Schema != nil && tx.Statement.Schema.Table == "policies" {
			tx.AddError(errors.New("delete failed"))
		}
	})
	w = doJSON(h, http.MethodDelete, "/api/v1/admin/policies/"+pol.Item.ID, jwt, nil)
	_ = srv.gdb.Callback().Delete().Remove("fail_del_pol_06")
	if w.Code != http.StatusInternalServerError || syncCalls.Load() != 1 {
		t.Fatalf("#06 deletePolicy expected restore call on local DB delete failure, got code=%d syncCalls=%d body=%s", w.Code, syncCalls.Load(), w.Body.String())
	}

	// --- #47: Cross-alias retry blocked (409, 0 drops) when username matches; older generation retries cleanly ---
	defRO, defRW := provision.PolicyMySQLUserNames(pol.Item.ID)
	aliasInst := mi.Item
	aliasInst.Host = "10.0.0.5"
	if err := srv.recordPendingMySQLCleanup(&aliasInst, "pw", pol.Item.ID, "alias err", defRO+"_2222", defRW+"_2222"); err != nil {
		t.Fatalf("#47 seed alias cleanup: %v", err)
	}
	var clAlias db.PendingMySQLCleanup
	_ = srv.gdb.First(&clAlias, "policy_id = ? AND host = ?", pol.Item.ID, "10.0.0.5").Error
	dropMu.Lock()
	lastDropList = nil
	dropMu.Unlock()
	w = doJSON(h, http.MethodPost, "/api/v1/admin/mysql-cleanups/"+clAlias.ID+"/retry", jwt, nil)
	dropMu.Lock()
	called := len(lastDropList)
	dropMu.Unlock()
	if w.Code != http.StatusConflict || called != 0 {
		t.Fatalf("#47 cross-alias active username must return 409 with 0 drops, got %d drops=%d %s", w.Code, called, w.Body.String())
	}

	// Different generation (_1111 vs active _2222) retries cleanly and drops only _1111.
	oldGenRW := defRW + "_1111"
	if err := srv.recordPendingMySQLCleanup(&aliasInst, "pw", pol.Item.ID, "old gen fail", "", oldGenRW); err != nil {
		t.Fatalf("#47 seed old gen cleanup: %v", err)
	}
	var clOldGen db.PendingMySQLCleanup
	_ = srv.gdb.First(&clOldGen, "policy_id = ? AND rw_user = ?", pol.Item.ID, oldGenRW).Error

	// --- #25: Single-account cleanup retry hitting plain connection error MUST NOT expand back to 2 accounts ---
	userDropErr = errors.New("connection reset by peer")
	w = doJSON(h, http.MethodPost, "/api/v1/admin/mysql-cleanups/"+clOldGen.ID+"/retry", jwt, nil)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("#25 retry expected 502, got %d %s", w.Code, w.Body.String())
	}
	dropMu.Lock()
	gotUsers := append([]string(nil), lastDropList...)
	dropMu.Unlock()
	if len(gotUsers) != 1 || gotUsers[0] != oldGenRW {
		t.Fatalf("#25 expected single account %q dropped, got %v", oldGenRW, gotUsers)
	}
	var clAfter25 db.PendingMySQLCleanup
	_ = srv.gdb.First(&clAfter25, "id = ?", clOldGen.ID).Error
	if clAfter25.ROUser != "" || clAfter25.RWUser != oldGenRW {
		t.Fatalf("#25 expected single-account scope preserved, got ro=%q rw=%q", clAfter25.ROUser, clAfter25.RWUser)
	}

	// Now retry succeeds cleanly for old generation _1111.
	userDropErr = nil
	w = doJSON(h, http.MethodPost, "/api/v1/admin/mysql-cleanups/"+clOldGen.ID+"/retry", jwt, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("#47 old generation cleanup retry expected 200, got %d %s", w.Code, w.Body.String())
	}
}

func TestMySQLInstanceDatabaseOptions(t *testing.T) {
	s, h, token := setupTestServer(t)
	const base = "/api/v1/admin/mysql-instances"
	payload := map[string]any{"name": "multi", "host": "db.invalid", "port": 3306, "admin_user": "admin", "secret": map[string]string{"admin_password": "mock"}}
	w := doJSON(h, "POST", base, token, payload)
	var result struct{ Item db.MySQLInstance }
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Item.DefaultDB != "" {
		t.Fatal(w.Code, w.Body.String())
	}
	path := base + "/" + result.Item.ID
	delete(payload, "secret")
	for _, scope := range []string{"orders, inventory", "omitted", "*", ""} {
		payload["default_db"] = scope
		if scope == "omitted" {
			delete(payload, "default_db")
		}
		w = doJSON(h, "PUT", path, token, payload)
		if scope == "*" {
			if w.Code != 400 {
				t.Fatal(w.Code)
			}
			continue
		}
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var saved db.MySQLInstance
		if err := s.gdb.First(&saved, "id=?", result.Item.ID).Error; err != nil {
			t.Fatal(err)
		}
		if scope == "" {
			if saved.DefaultDB != "" {
				t.Fatal(saved.DefaultDB)
			}
			continue
		}
		if saved.DefaultDB != "orders,inventory" {
			t.Fatal(saved.DefaultDB)
		}
		s.gdb.Model(&saved).Update("ready", true)
		w = doJSON(h, "GET", path+"/databases", token, nil)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `["orders","inventory"]`) {
			t.Fatal(w.Code, w.Body.String())
		}
	}
}
