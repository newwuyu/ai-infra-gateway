package service

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ai-infra-gateway/internal/approval"
	"ai-infra-gateway/internal/config"
	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/executor"
	"ai-infra-gateway/internal/policy"
	"ai-infra-gateway/internal/provision"

	"gorm.io/gorm"
)

func TestReleaseBeginFailureRemainsHeld(t *testing.T) {
	cfg := config.Default()
	cfg.DBDSN = ":memory:"
	gdb, err := db.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	gw := NewGateway(gdb, nil, nil)
	const key = "ssh:busy"
	guard, err := gw.Guard(key)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	gw.gdb = gdb.WithContext(ctx)
	if err := guard.Finish(false); err == nil {
		t.Fatal("expected failed transaction start")
	}
	gw.gdb = gdb
	guard.Close()
	if !gw.Held(key) {
		t.Fatal("deferred cleanup retried failed release")
	}
}

func TestSSHExecRecordsNonZeroExitOutcome(t *testing.T) {
	cfg := &config.Config{
		DBDriver: "sqlite",
		DBDSN:    filepath.Join(t.TempDir(), "svc.db"),
	}
	gdb, err := db.Open(cfg)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := gdb.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	key := make([]byte, 32)
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	appSvc := approval.NewService(gdb, cipher, 10)
	gw := NewGateway(gdb, cipher, appSvc)

	execPEM, err := provision.GenerateExecPrivateKeyPEM()
	if err != nil {
		t.Fatalf("GenerateExecPrivateKeyPEM: %v", err)
	}
	secJSON, _ := json.Marshal(db.SSHHostSecret{ExecPrivateKey: execPEM})
	encSec, err := cipher.Encrypt(secJSON, "ssh_host:ssh-13")
	if err != nil {
		t.Fatalf("Encrypt ssh secret: %v", err)
	}
	agent := db.Agent{ID: "ag-13", Name: "agent-13", TokenHash: "h13", TokenPrefix: "agw_13", Enabled: true}
	host := db.SSHHost{
		ID: "ssh-13", Name: "box-13", Env: "dev", Host: "10.0.0.13", Port: 22,
		AdminUser: "root", ExecUser: "agw_exec", HostKeyFP: "SHA256:FP13", LandlockABI: 3, Ready: true,
		SecretEnc: encSec,
	}
	pol := db.Policy{
		ID: "pol-13", AgentID: agent.ID, TargetType: "ssh", TargetID: host.ID, Enabled: true, Preset: "ssh_restricted",
		RulesJSON: `{"mode":"restricted","path_rules":[{"path":"/data","read":true,"write":false,"delete":true}],"allowed_commands":["ls"],"approval_commands":["rm"],"denied_commands":[]}`,
	}
	for _, rec := range []any{&agent, &host, &pol} {
		if err := gdb.Create(rec).Error; err != nil {
			t.Fatalf("seed record: %v", err)
		}
	}

	guard, err := gw.Guard("ssh:" + host.ID)
	if err != nil {
		t.Fatal(err)
	}
	agent.MaxConsecutiveDenies = 1
	blocked, err := gw.SSHExec(context.Background(), &agent, SSHExecInput{Instance: host.Name, Command: "ls"})
	if err != nil || blocked.RuleHit != "dispatch.held" || blocked.Status != "denied" {
		t.Fatalf("held SSH dispatch: %+v, %v", blocked, err)
	}
	if err := guard.Finish(false); err != nil {
		t.Fatal(err)
	}
	if err := gdb.First(&agent, "id=?", agent.ID).Error; err != nil || !agent.Enabled || agent.ConsecutiveDenies != 0 {
		t.Fatal("maintenance counted as denied")
	}
	origExec := executeSSHFunc
	defer func() { executeSSHFunc = origExec }()

	for _, code := range []int{2, 86, 127} {
		exitCode := code
		executeSSHFunc = func(_ context.Context, _ *crypto.Cipher, _ *db.SSHHost, _ string, _ policy.SSHRules) (*executor.SSHExecResult, error) {
			return &executor.SSHExecResult{ExitCode: exitCode, Stderr: fmt.Sprintf("err-%d", exitCode)}, nil
		}
		first, err := gw.SSHExec(context.Background(), &agent, SSHExecInput{Instance: host.Name, Command: "rm /data/file.txt"})
		if err != nil || first.Status != "pending_approval" {
			t.Fatalf("exit=%d expected pending_approval, got resp=%+v err=%v", code, first, err)
		}
		if _, err := appSvc.Approve(first.ApprovalID, "admin", "批准测试意见"); err != nil {
			t.Fatalf("Approve: %v", err)
		}
		second, err := gw.SSHExec(context.Background(), &agent, SSHExecInput{Instance: host.Name, Command: "rm /data/file.txt", ApprovalID: first.ApprovalID})
		if err != nil || second.Status != "nonzero" {
			t.Fatalf("exit=%d expected nonzero, got resp=%+v err=%v", code, second, err)
		}
		var ticket db.ApprovalRequest
		if err := gdb.First(&ticket, "id = ?", first.ApprovalID).Error; err != nil && err != gorm.ErrRecordNotFound {
			t.Fatalf("load ticket: %v", err)
		}
		if ticket.Comment != "批准测试意见" {
			t.Fatalf("exit=%d original comment overwritten: %q", code, ticket.Comment)
		}
		want := fmt.Sprintf("exit=%d", code)
		if !strings.Contains(ticket.ExecOutcome, want) {
			t.Fatalf("exit=%d expected exec_outcome containing %q, got %q", code, want, ticket.ExecOutcome)
		}
		if ticket.Status != "executed" || ticket.UpdatedAt.Before(time.Now().Add(-time.Minute)) {
			t.Fatalf("exit=%d unexpected ticket state: %+v", code, ticket)
		}
	}
}
