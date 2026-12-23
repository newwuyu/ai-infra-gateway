package approval

import (
	"bytes"
	"errors"
	"log"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"ai-infra-gateway/internal/config"
	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"
)

func setupTestApprovalService(t *testing.T) *Service {
	t.Helper()
	cfg := config.Default()
	cfg.DBDriver = "sqlite"
	cfg.DBDSN = ":memory:"
	gdb, err := db.Open(cfg)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	key, _ := crypto.ParseMasterKey("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	return NewService(gdb, cipher, 5)
}

func TestApprovalCASApproveVsReject(t *testing.T) {
	svc := setupTestApprovalService(t)
	ticket, err := svc.CreatePending(CreateParams{
		TraceID:           "t1",
		AgentID:           "a1",
		AgentName:         "agent-1",
		TargetType:        "mysql",
		TargetID:          "m1",
		TargetName:        "db-1",
		ActionType:        "mysql_query",
		EnvFingerprint:    "10.0.0.1:3306/app",
		RawPayload:        "UPDATE users SET active = 0 WHERE id = 1",
		NormalizedPayload: "UPDATE users SET active = 0 WHERE id = 1",
	})
	if err != nil {
		t.Fatalf("CreatePending: %v", err)
	}

	var (
		mu         sync.Mutex
		approveErr error
		rejectErr  error
		wg         sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := svc.Approve(ticket.ID, "admin-a", "ok")
		mu.Lock()
		approveErr = err
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		_, err := svc.Reject(ticket.ID, "admin-b", "no")
		mu.Lock()
		rejectErr = err
		mu.Unlock()
	}()
	wg.Wait()

	if (approveErr == nil) == (rejectErr == nil) {
		t.Fatalf("exactly one of Approve/Reject must succeed; approveErr=%v rejectErr=%v", approveErr, rejectErr)
	}
	var final db.ApprovalRequest
	if err := svc.gdb.First(&final, "id = ?", ticket.ID).Error; err != nil {
		t.Fatalf("reload ticket: %v", err)
	}
	if approveErr == nil && final.Status != "approved" {
		t.Fatalf("expected approved status, got %q", final.Status)
	}
	if rejectErr == nil && final.Status != "rejected" {
		t.Fatalf("expected rejected status, got %q", final.Status)
	}
}

func TestApprovalEnvFingerprintAndInvalidateByTarget(t *testing.T) {
	svc := setupTestApprovalService(t)
	sqlText := "UPDATE orders SET status = 'done' WHERE id = 1"
	ticket, err := svc.CreatePending(CreateParams{
		TraceID:           "t2",
		AgentID:           "a1",
		TargetType:        "mysql",
		TargetID:          "m1",
		ActionType:        "mysql_query",
		EnvFingerprint:    "10.0.0.1:3306/app",
		RawPayload:        sqlText,
		NormalizedPayload: sqlText,
	})
	if err != nil {
		t.Fatalf("CreatePending: %v", err)
	}
	if _, err := svc.Approve(ticket.ID, "admin", "ok"); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	// Drift in target env fingerprint MUST be rejected.
	if _, err := svc.VerifyAndConsume(ticket.ID, "a1", "mysql", "m1", "mysql_query", "10.0.0.2:3306/app", sqlText); err == nil {
		t.Fatal("expected VerifyAndConsume to reject changed env fingerprint")
	}

	// Matching fingerprint consumes ticket once.
	if _, err := svc.VerifyAndConsume(ticket.ID, "a1", "mysql", "m1", "mysql_query", "10.0.0.1:3306/app", sqlText); err != nil {
		t.Fatalf("expected VerifyAndConsume to succeed, got %v", err)
	}
	if _, err := svc.VerifyAndConsume(ticket.ID, "a1", "mysql", "m1", "mysql_query", "10.0.0.1:3306/app", sqlText); err == nil {
		t.Fatal("expected second VerifyAndConsume to fail")
	}

	// InvalidatePendingByTarget must expire pending/approved tickets without touching executed/rejected.
	pTicket, _ := svc.CreatePending(CreateParams{TraceID: "t3", AgentID: "a1", TargetType: "mysql", TargetID: "m1", ActionType: "mysql_query", EnvFingerprint: "fp", NormalizedPayload: "p"})
	aTicket, _ := svc.CreatePending(CreateParams{TraceID: "t4", AgentID: "a1", TargetType: "mysql", TargetID: "m1", ActionType: "mysql_query", EnvFingerprint: "fp", NormalizedPayload: "a"})
	_, _ = svc.Approve(aTicket.ID, "admin", "ok")
	rTicket, _ := svc.CreatePending(CreateParams{TraceID: "t5", AgentID: "a1", TargetType: "mysql", TargetID: "m1", ActionType: "mysql_query", EnvFingerprint: "fp", NormalizedPayload: "r"})
	_, _ = svc.Reject(rTicket.ID, "admin", "no")

	if err := svc.InvalidatePendingByTarget("mysql", "m1", "target changed"); err != nil {
		t.Fatalf("InvalidatePendingByTarget: %v", err)
	}
	checkStatus := func(id, want string) {
		var row db.ApprovalRequest
		if err := svc.gdb.First(&row, "id = ?", id).Error; err != nil {
			t.Fatalf("load %s: %v", id, err)
		}
		if row.Status != want {
			t.Fatalf("ticket %s expected %q, got %q", id, want, row.Status)
		}
	}
	checkStatus(ticket.ID, "executed")
	checkStatus(pTicket.ID, "expired")
	checkStatus(aTicket.ID, "expired")
	checkStatus(rTicket.ID, "rejected")

	// Already-expired pending ticket must be rejected by Approve and atomically marked expired.
	expTicket, _ := svc.CreatePending(CreateParams{TraceID: "t6", AgentID: "a1", TargetType: "mysql", TargetID: "m2", ActionType: "mysql_query", EnvFingerprint: "fp", NormalizedPayload: "x"})
	svc.gdb.Model(&db.ApprovalRequest{}).Where("id = ?", expTicket.ID).Update("expires_at", time.Now().Add(-time.Minute))
	if _, err := svc.Approve(expTicket.ID, "admin", "late"); err == nil {
		t.Fatal("expected Approve on expired ticket to fail")
	}
	checkStatus(expTicket.ID, "expired")

	// #03: Already-expired pending ticket must also be rejected by Reject (and marked expired).
	expTicket2, _ := svc.CreatePending(CreateParams{TraceID: "t7", AgentID: "a1", TargetType: "mysql", TargetID: "m2", ActionType: "mysql_query", EnvFingerprint: "fp", NormalizedPayload: "y"})
	svc.gdb.Model(&db.ApprovalRequest{}).Where("id = ?", expTicket2.ID).Update("expires_at", time.Now().Add(-time.Minute))
	if _, err := svc.Reject(expTicket2.ID, "admin", "late reject"); err == nil {
		t.Fatal("expected Reject on expired ticket to fail")
	}
	checkStatus(expTicket2.ID, "expired")

	// #22: Telegram URL resolution without explicit URL.
	tgURL, err := ValidateAndResolveWebhookURL(&WebhookConfig{Provider: "telegram", Secret: "123:ABC", ChatID: "999"})
	if err != nil || tgURL != "https://api.telegram.org/bot123:ABC/sendMessage" {
		t.Fatalf("unexpected telegram URL: %q err=%v", tgURL, err)
	}
	if _, err := ValidateAndResolveWebhookURL(&WebhookConfig{Provider: "feishu"}); err == nil {
		t.Fatal("expected empty feishu URL to fail validation")
	}

	// #40: Business error detection on HTTP 200 payloads.
	if err := checkWebhookBusinessResponse("feishu", []byte(`{"code":19001,"msg":"bad sign"}`)); err == nil {
		t.Fatal("expected feishu business error detected")
	}
	if err := checkWebhookBusinessResponse("dingtalk", []byte(`{"errcode":310000,"errmsg":"keywords not in content"}`)); err == nil {
		t.Fatal("expected dingtalk business error detected")
	}
	if err := checkWebhookBusinessResponse("telegram", []byte(`{"ok":false,"description":"chat not found"}`)); err == nil {
		t.Fatal("expected telegram business error detected")
	}
	if err := checkWebhookBusinessResponse("feishu", []byte(`{"code":0,"msg":"success"}`)); err != nil {
		t.Fatalf("expected feishu success, got %v", err)
	}
	// #40: Empty/non-JSON/missing-status-field responses MUST fail for structured providers.
	for _, tc := range []struct {
		provider string
		body     string
	}{
		{"feishu", ""},
		{"feishu", "ok"},
		{"feishu", `{"msg":"no code"}`},
		{"dingtalk", `{"errmsg":"no errcode"}`},
		{"telegram", `{"result":true}`},
		{"bark", `{"message":"no code"}`},
	} {
		if err := checkWebhookBusinessResponse(tc.provider, []byte(tc.body)); err == nil {
			t.Fatalf("expected provider %s body %q rejected", tc.provider, tc.body)
		}
	}
}

type failingRoundTripper struct{ err error }

func (f failingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return nil, f.err
}

func TestWebhookErrorRedactsTelegramSecretAndURL(t *testing.T) {
	svc := setupTestApprovalService(t)
	secret := "999888777:AAESecretBotTokenValueXYZ"
	svc.httpClient = &http.Client{
		Transport: failingRoundTripper{err: errors.New("dial tcp: connection refused https://api.telegram.org/bot" + secret + "/sendMessage")},
	}
	cfg := &WebhookConfig{
		Enabled:  true,
		Provider: "telegram",
		Secret:   secret,
		ChatID:   "12345",
	}
	err := svc.SendTestWebhook(cfg)
	if err == nil {
		t.Fatal("expected webhook failure")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "api.telegram.org/bot") {
		t.Fatalf("webhook error leaked secret/URL: %s", err.Error())
	}

	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	if saveErr := svc.SaveWebhookConfig(cfg); saveErr != nil {
		t.Fatalf("SaveWebhookConfig: %v", saveErr)
	}
	svc.notifyPending(&db.ApprovalRequest{ID: "app-secret-test", ExpiresAt: time.Now().Add(time.Minute)})
	if strings.Contains(logBuf.String(), secret) || strings.Contains(logBuf.String(), "api.telegram.org/bot") {
		t.Fatalf("notifyPending log leaked secret/URL: %s", logBuf.String())
	}

	// #13: RecordExecutionOutcome must preserve a 167-char Chinese approval comment in full and record outcome separately.
	longComment := strings.Repeat("批", 167)
	tk, err := svc.CreatePending(CreateParams{
		TraceID: "t-13", AgentID: "a1", TargetType: "mysql", TargetID: "m1",
		ActionType: "mysql_query", EnvFingerprint: "fp", NormalizedPayload: "INSERT INTO t VALUES (1)",
	})
	if err != nil {
		t.Fatalf("CreatePending: %v", err)
	}
	if _, err := svc.Approve(tk.ID, "admin", longComment); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if _, err := svc.VerifyAndConsume(tk.ID, "a1", "mysql", "m1", "mysql_query", "fp", "INSERT INTO t VALUES (1)"); err != nil {
		t.Fatalf("VerifyAndConsume: %v", err)
	}
	svc.RecordExecutionOutcome(tk.ID, "已消费但执行失败: timeout")
	var updated db.ApprovalRequest
	if err := svc.gdb.First(&updated, "id = ?", tk.ID).Error; err != nil {
		t.Fatalf("reload ticket: %v", err)
	}
	if updated.Comment != longComment || !strings.Contains(updated.ExecOutcome, "timeout") {
		t.Fatalf("#13 expected full comment preserved and exec_outcome populated separately, got commentLen=%d exec_outcome=%q", len([]rune(updated.Comment)), updated.ExecOutcome)
	}
}
