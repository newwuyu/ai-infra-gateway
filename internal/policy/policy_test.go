package policy

import (
	"strings"
	"testing"
)

func TestEvaluateMySQL(t *testing.T) {
	ro := DefaultMySQLRORules()
	ro.BlockedTables = []string{"admin_secrets", "users"}

	rw := DefaultMySQLRWApprovalRules()
	rw.BlockedTables = []string{"admin_secrets"}

	tests := []struct {
		name       string
		sql        string
		rules      MySQLRules
		wantDec    Decision
		wantSubstr string
		wantRW     bool
	}{
		{"select auto limit", "SELECT id, name FROM orders", ro, DecisionAllow, "limit 100", false},
		{"select clamp limit", "SELECT id FROM orders LIMIT 5000", ro, DecisionAllow, "limit 100", false},
		{"select keep small limit", "SELECT id FROM orders LIMIT 10", ro, DecisionAllow, "limit 10", false},
		{"subquery blocked table", "SELECT * FROM orders WHERE user_id IN (SELECT id FROM admin_secrets)", ro, DecisionDeny, "", false},
		{"multi statement denied", "SELECT 1; DROP TABLE orders", ro, DecisionDeny, "", false},
		{"into outfile denied", "SELECT * FROM orders INTO OUTFILE '/tmp/a.csv'", ro, DecisionDeny, "", false},
		{"sleep denied", "SELECT SLEEP(10)", ro, DecisionDeny, "", false},
		{"show tables allowed", "SHOW TABLES", ro, DecisionAllow, "SHOW TABLES", false},
		{"show create blocked", "SHOW CREATE TABLE admin_secrets", ro, DecisionDeny, "", false},
		{"select mysql.user blocked", "SELECT * FROM mysql.user", ro, DecisionDeny, "", false},
		{"describe allowed", "DESCRIBE orders", ro, DecisionAllow, "DESCRIBE orders", false},
		{"describe blocked", "DESCRIBE admin_secrets", ro, DecisionDeny, "", false},
		{"explain select allowed", "EXPLAIN SELECT id FROM orders WHERE id = 1", ro, DecisionAllow, "EXPLAIN", false},
		{"explain blocked table", "EXPLAIN SELECT id FROM admin_secrets", ro, DecisionDeny, "", false},
		{"update denied in ro", "UPDATE orders SET status='done' WHERE id = 1", ro, DecisionDeny, "", false},
		{"update approval in rw", "UPDATE orders SET status='done' WHERE id = 1", rw, DecisionRequireApproval, "", true},
		{"update without where denied", "UPDATE orders SET status='done'", rw, DecisionDeny, "", false},
		{"update tautology denied", "UPDATE orders SET status='done' WHERE 1=1", rw, DecisionDeny, "", false},
		{"delete approval in rw", "DELETE FROM orders WHERE id = 42", rw, DecisionRequireApproval, "", true},
		{"ddl denied in rw", "DROP TABLE orders", rw, DecisionDeny, "", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateMySQL(tc.sql, tc.rules)
			if got.Decision != tc.wantDec {
				t.Fatalf("SQL %q: decision=%s (rule=%s reason=%s), want %s", tc.sql, got.Decision, got.RuleHit, got.Reason, tc.wantDec)
			}
			if tc.wantSubstr != "" && !strings.Contains(strings.ToLower(got.Rewritten), strings.ToLower(tc.wantSubstr)) {
				t.Fatalf("SQL %q: rewritten=%q, want substr %q", tc.sql, got.Rewritten, tc.wantSubstr)
			}
			if tc.wantDec != DecisionDeny && got.UseRW != tc.wantRW {
				t.Fatalf("SQL %q: useRW=%v, want %v", tc.sql, got.UseRW, tc.wantRW)
			}
		})
	}
}

func TestLandlockPathRuleValidation(t *testing.T) {
	// Parent broader than child MUST be rejected to match Landlock additive semantics.
	if err := ValidatePathRules([]PathRule{
		{Path: "/data", Read: true, Write: true, Delete: true},
		{Path: "/data/ro", Read: true, Write: false, Delete: false},
	}); err == nil {
		t.Fatal("expected error when child narrows parent permissions under Landlock")
	}

	// Child strictly expanding parent (or sibling directories) MUST succeed.
	if err := ValidatePathRules([]PathRule{
		{Path: "/data/logs", Read: true},
		{Path: "/data/config", Read: true, Write: true},
		{Path: "/data/workspace", Read: true, Write: true, Delete: true},
		{Path: "/data/logs/tmp", Read: true, Write: true},
	}); err != nil {
		t.Fatalf("expected valid sibling/expanding rules, got error: %v", err)
	}

	// Relative path must be rejected.
	if err := ValidatePathRules([]PathRule{{Path: "logs", Read: true}}); err == nil {
		t.Fatal("expected error for relative path rule")
	}
}

func TestEvaluateSSHAndUnifiedTemplate(t *testing.T) {
	aclRules := DefaultSSHRestrictedRules()
	aclRules.WorkingDir = "/data/workspace"
	aclRules.AllowedCommands = []string{"cat", "ls", "tail", "grep", "touch", "mkdir", "cp", "mv", "rm", "docker", "systemctl"}
	aclRules.DeniedCommands = []string{"sudo", "bash", "sh"}
	aclRules.PathRules = []PathRule{
		{Path: "/data/logs", Read: true},
		{Path: "/data/config", Read: true, Write: true},
		{Path: "/data/workspace", Read: true, Write: true, Delete: true},
	}

	tests := []struct {
		name    string
		cmd     string
		wantDec Decision
	}{
		{"read logs", "cat /data/logs/app.log", DecisionAllow},
		{"write logs denied", "touch /data/logs/evil.log", DecisionDeny},
		{"delete logs denied", "rm /data/logs/app.log", DecisionDeny},
		{"write config allowed", "touch /data/config/new.conf", DecisionAllow},
		{"delete config denied", "rm /data/config/app.conf", DecisionDeny},
		{"delete workspace allowed", "rm /data/workspace/tmp.txt", DecisionAllow},
		{"cp logs to config allowed", "cp /data/logs/app.log /data/config/bak.log", DecisionAllow},
		{"mv config to workspace denied", "mv /data/config/app.conf /data/workspace/app.conf", DecisionDeny},
		{"mv workspace to config allowed", "mv /data/workspace/tmp.txt /data/config/tmp.txt", DecisionAllow},
		{"quote split blocked", `cat /etc/shad""ow`, DecisionDeny},
		{"glob blocked", `cat /etc/sh*dow`, DecisionDeny},
		{"param exp blocked", `cat $HOME/.ssh/id_rsa`, DecisionDeny},
		{"docker flag bypass blocked", `docker --log-level=error exec api sh`, DecisionDeny},
		{"systemctl flag bypass blocked", `systemctl --no-pager disable nginx`, DecisionDeny},
		{"blocked overrides path_rules", "cat /data/workspace/.env", DecisionDeny},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := EvaluateSSHCommand(tc.cmd, aclRules)
			if res.Decision != tc.wantDec {
				t.Fatalf("CMD %q: got %s (rule=%s reason=%s), want %s", tc.cmd, res.Decision, res.RuleHit, res.Reason, tc.wantDec)
			}
		})
	}

	// Unified template AST check.
	tplRules := DefaultSSHTemplateRules()
	tplRules.PathRules = []PathRule{{Path: "/var/log/nginx", Read: true}}
	tplRules.Templates = []SSHTemplate{
		{ID: "pcat", Name: "cat", Command: "cat {{target}}", Params: map[string]string{"target": `^.*$`}},
		{ID: "safe", Name: "tail", Command: "tail -n {{lines}} /var/log/nginx/{{file}}", Params: map[string]string{"lines": `^[1-9][0-9]{0,2}$`, "file": `^(access|error)\.log$`}},
	}
	if r := EvaluateSSHTemplate("pcat", map[string]string{"target": "/etc/shadow"}, tplRules); r.Decision != DecisionDeny {
		t.Fatalf("expected template blocked for /etc/shadow, got %+v", r)
	}
	if r := EvaluateSSHTemplate("safe", map[string]string{"lines": "20", "file": "error.log"}, tplRules); r.Decision != DecisionAllow {
		t.Fatalf("expected safe template allowed, got %+v", r)
	}
}

func TestLegacyMySQLNormalization(t *testing.T) {
	raw := `{"allowed_statements":["select","SELECT"],"approval_statements":["select","update"]}`
	m, err := ParseMySQLRules(raw)
	if err != nil {
		t.Fatalf("ParseMySQLRules: %v", err)
	}
	if len(m.AllowedStatements) != 1 || m.AllowedStatements[0] != "SELECT" {
		t.Fatalf("expected [SELECT], got %+v", m.AllowedStatements)
	}
	if len(m.ApprovalStatements) != 1 || m.ApprovalStatements[0] != "UPDATE" {
		t.Fatalf("expected [UPDATE], got %+v", m.ApprovalStatements)
	}
	if !m.BlockSystemSchemas || !m.RequireWhereOnDML {
		t.Fatalf("expected secure defaults true, got %+v", m)
	}
}

func TestMaskRegexAndTemplateParamValidation(t *testing.T) {
	badMask := `{"allowed_statements":["SELECT"],"mask_columns":[{"pattern":"[unclosed","strategy":"redact"}]}`
	if _, err := ParseMySQLRules(badMask); err == nil {
		t.Fatal("expected ParseMySQLRules to reject invalid mask regex")
	}
	emptyMask := `{"allowed_statements":["SELECT"],"mask_columns":[{"pattern":"   ","strategy":"redact"}]}`
	if _, err := ParseMySQLRules(emptyMask); err == nil {
		t.Fatal("expected ParseMySQLRules to reject empty mask pattern")
	}
	badStrat := `{"allowed_statements":["SELECT"],"mask_columns":[{"pattern":"email","strategy":"unknown_mode"}]}`
	if _, err := ParseMySQLRules(badStrat); err == nil {
		t.Fatal("expected ParseMySQLRules to reject unknown mask strategy")
	}
	goodMask := `{"allowed_statements":["SELECT"],"mask_columns":[{"pattern":"(?i)phone","strategy":"phone_mask"}]}`
	if _, err := ParseMySQLRules(goodMask); err != nil {
		t.Fatalf("expected valid mask rule to pass, got %v", err)
	}

	badTpl := `{"mode":"template","templates":[{"id":"t1","command":"echo {{x}}","params":{"x":"(unclosed"}}]}`
	if _, err := ParseSSHRules(badTpl); err == nil {
		t.Fatal("expected ParseSSHRules to reject invalid template param regex")
	}

	// #32: Empty mask strategy normalizes to "redact" (never skipped at runtime).
	blankStrat := `{"allowed_statements":["SELECT"],"mask_columns":[{"pattern":"secret","strategy":""}]}`
	parsed, err := ParseMySQLRules(blankStrat)
	if err != nil {
		t.Fatalf("ParseMySQLRules blank strategy: %v", err)
	}
	if parsed.MaskColumns[0].Strategy != "redact" {
		t.Fatalf("expected blank strategy normalized to redact, got %q", parsed.MaskColumns[0].Strategy)
	}

	// #42: EXPLAIN FORMAT=JSON preserves format prefix.
	ex := EvaluateMySQL("EXPLAIN FORMAT=JSON SELECT * FROM orders WHERE id = 1", DefaultMySQLRORules())
	if ex.Decision != DecisionAllow || !strings.HasPrefix(strings.ToUpper(ex.Rewritten), "EXPLAIN FORMAT=JSON ") {
		t.Fatalf("expected EXPLAIN FORMAT=JSON preserved, got decision=%s rewritten=%q", ex.Decision, ex.Rewritten)
	}

	// #34: Default-DB-qualified AllowedTables matches bare query table name.
	qualRules := DefaultMySQLRORules()
	qualRules.AllowedTables = []string{"orders.items"}
	qRes := EvaluateMySQL("SELECT * FROM items LIMIT 10", qualRules)
	if qRes.Decision != DecisionAllow {
		t.Fatalf("expected bare table query allowed by qualified orders.items, got %+v", qRes)
	}
	qOther := EvaluateMySQL("SELECT * FROM other_db.items LIMIT 10", qualRules)
	if qOther.Decision != DecisionDeny {
		t.Fatalf("expected other_db.items denied by orders.items whitelist, got %+v", qOther)
	}

	// #20: Short numeric flag `-c 100` on tail must not be treated as a relative path.
	sshRules := DefaultSSHRestrictedRules()
	sshRules.PathRules = []PathRule{{Path: "/data/logs", Read: true}}
	tailRes := EvaluateSSHCommand("tail -c 100 /data/logs/app.log", sshRules)
	if tailRes.Decision != DecisionAllow {
		t.Fatalf("expected tail -c 100 allowed, got %+v", tailRes)
	}

	// #34: Segmented backticks `demo`.`orders` match consistently and cross-DB blocked tables are rejected.
	btRules := DefaultMySQLRORules()
	btRules.AllowedTables = []string{"`demo`.`orders`"}
	parsedBT, err := ParseMySQLRules(`{"allowed_statements":["SELECT"],"allowed_tables":["` + "`demo`.`orders`" + `"]}`)
	if err != nil {
		t.Fatalf("expected segmented backtick table parsed, got %v", err)
	}
	if len(parsedBT.AllowedTables) != 1 || parsedBT.AllowedTables[0] != "demo.orders" {
		t.Fatalf("expected canonical demo.orders, got %+v", parsedBT.AllowedTables)
	}
	if r := EvaluateMySQL("SELECT * FROM `demo`.`orders` LIMIT 10", parsedBT); r.Decision != DecisionAllow {
		t.Fatalf("expected backticked demo.orders allowed, got %+v", r)
	}
	if err := ValidateMySQLTablesForDB("demo", MySQLRules{BlockedTables: []string{"other_db.secret"}}); err == nil {
		t.Fatal("expected cross-DB blocked table rejected")
	}

	// #46: Basic command allow/denylist reject multi-word entries; approval_commands allows them.
	if _, err := ParseSSHRules(`{"mode":"restricted","allowed_commands":["ls cat"]}`); err == nil {
		t.Fatal("expected multi-word allowed_commands rejected")
	}
	if _, err := ParseSSHRules(`{"mode":"restricted","denied_commands":["rm sudo"]}`); err == nil {
		t.Fatal("expected multi-word denied_commands rejected")
	}
	if _, err := ParseSSHRules(`{"mode":"restricted","allowed_commands":["systemctl"],"approval_commands":["systemctl restart"]}`); err != nil {
		t.Fatalf("expected multi-word approval_commands allowed, got %v", err)
	}

	// #19: Duplicate template IDs rejected; default template passes its own PathRules.
	dupTpl := `{"mode":"template","templates":[{"id":"a","name":"A","command":"df -h"},{"id":"a","name":"B","command":"uptime"}]}`
	if _, err := ParseSSHRules(dupTpl); err == nil {
		t.Fatal("expected duplicate template IDs rejected")
	}
	defTpl := DefaultSSHTemplateRules()
	tplEval := EvaluateSSHTemplate("tail_syslog", map[string]string{"lines": "20", "file": "nginx/error.log"}, defTpl)
	if tplEval.Decision != DecisionAllow {
		t.Fatalf("expected default tail_syslog template allowed by default PathRules, got %+v", tplEval)
	}
}
