package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"testing"

	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/executor"
	"ai-infra-gateway/internal/policy"
	"github.com/go-sql-driver/mysql"
)

const scopeBase = "/api/v1/admin/"

type scopeBody = map[string]any

func scopeFixture(t *testing.T, scope string, port int, password string) (*Server, func(string, string, scopeBody, int) string, scopeBody) {
	t.Helper()
	s, h, token := setupTestServer(t)
	request := func(method, path string, payload scopeBody, status int) string {
		t.Helper()
		w := doJSON(h, method, scopeBase+path, token, payload)
		if w.Code != status {
			t.Fatalf("%s %s: got %d want %d: %s", method, path, w.Code, status, w.Body.String())
		}
		var resp struct{ Item struct{ ID string } }
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp.Item.ID
	}
	agent := request("POST", "agents", scopeBody{"name": "scope-test"}, 201)
	inst := request("POST", "mysql-instances", scopeBody{"name": "multi", "host": "127.0.0.1", "port": port, "admin_user": "root", "default_db": scope, "secret": scopeBody{"admin_password": password}}, 201)
	if err := s.gdb.Model(&db.MySQLInstance{}).Where("id=?", inst).Update("ready", true).Error; err != nil {
		t.Fatal(err)
	}
	return s, request, scopeBody{"agent_id": agent, "target_id": inst, "target_type": "mysql"}
}

func scopePolicy(t *testing.T, s *Server, id string, want ...string) db.Policy {
	t.Helper()
	var p db.Policy
	if err := s.gdb.First(&p, "id=?", id).Error; err != nil {
		t.Fatal(err)
	}
	r, err := policy.ParseMySQLRules(p.RulesJSON)
	if err != nil || !slices.Equal(r.AllowedDatabases, want) {
		t.Fatalf("expected %v got %v: %v", want, r.AllowedDatabases, err)
	}
	return p
}

func TestMySQLDatabaseModes(t *testing.T) {
	s, request, payload := scopeFixture(t, "app,other,third,mysql", 3306, "mock")
	visible := []string{"mysql", "app", "outside"}
	var discoveryErr error
	s.mysqlDatabases = func(context.Context, *db.MySQLInstance, string) ([]string, error) { return visible, discoveryErr }
	calls := 0
	s.mysqlSyncer = func(_ context.Context, _ *db.MySQLInstance, _, _ string, r policy.MySQLRules, plan *db.MySQLProvisionedSecret) (*db.MySQLProvisionedSecret, error) {
		calls++
		if slices.Contains(r.AllowedDatabases, "outside") || slices.Contains(r.AllowedDatabases, "mysql") {
			t.Fatal(r.AllowedDatabases)
		}
		return &db.MySQLProvisionedSecret{ROUser: plan.ROUser, ROPass: "mock"}, nil
	}
	payload["rules_json"] = `{"database_mode":"selected","allowed_statements":["SELECT"],"allowed_databases":["outside"]}`
	request("POST", "policies", payload, 400)
	for _, mode := range []string{"current", "dynamic"} {
		payload["rules_json"] = fmt.Sprintf(`{"database_mode":"%s","allowed_statements":["SELECT"],"allowed_databases":["outside"]}`, mode)
		request("POST", "policies", payload, 400)
	}
	payload["rules_json"] = `{"database_mode":"current","allowed_statements":["SELECT"]}`
	id := request("POST", "policies", payload, 201)
	current := scopePolicy(t, s, id, "app")
	visible = append(visible, "other")
	s.refreshDynamicPolicies(t.Context())
	if calls != 1 {
		t.Fatal("snapshot changed")
	}
	payload["rules_json"] = current.RulesJSON
	request("POST", "policies", payload, 200)
	scopePolicy(t, s, id, "app")
	request("PUT", "policies/"+id, scopeBody{"rules_json": `{"database_mode":"dynamic","allowed_statements":["SELECT"]}`}, 200)
	dynamic := scopePolicy(t, s, id, "app", "other")
	s.refreshDynamicPolicies(t.Context())
	if calls != 3 {
		t.Fatal("unchanged policy re-synced", calls)
	}
	ticket := db.ApprovalRequest{ID: "scope-ticket", AgentID: dynamic.AgentID, TargetType: "mysql", TargetID: dynamic.TargetID, Status: "approved"}
	if err := s.gdb.Create(&ticket).Error; err != nil {
		t.Fatal(err)
	}
	visible = []string{"third", "other", "outside"}
	s.refreshDynamicPolicies(t.Context())
	p := scopePolicy(t, s, id, "other", "third")
	if err := s.gdb.First(&ticket, "id=?", ticket.ID).Error; err != nil || ticket.Status != "expired" {
		t.Fatal(ticket.Status, err)
	}
	discoveryErr = errors.New("offline")
	if err := s.refreshDynamicPolicy(t.Context(), p); err == nil {
		t.Fatal("expected discovery failure")
	}
	scopePolicy(t, s, id, "other", "third")
	discoveryErr = nil
	visible = []string{"mysql", "outside"}
	s.refreshDynamicPolicies(t.Context())
	empty := scopePolicy(t, s, id)
	if !empty.Enabled {
		t.Fatal("empty dynamic policy must keep watching")
	}
	visible = []string{"app"}
	s.refreshDynamicPolicies(t.Context())
	scopePolicy(t, s, id, "app")
	oldSync := s.mysqlSyncer
	visible = append(visible, "other")
	s.mysqlSyncer = func(ctx context.Context, inst *db.MySQLInstance, pass, polID string, r policy.MySQLRules, plan *db.MySQLProvisionedSecret) (*db.MySQLProvisionedSecret, error) {
		if len(r.AllowedDatabases) > 1 {
			return nil, errors.New("mock grant failure")
		}
		return oldSync(ctx, inst, pass, polID, r, plan)
	}
	s.refreshDynamicPolicies(t.Context())
	restored := scopePolicy(t, s, id, "app")
	if !restored.Enabled || s.gw.Held("policy:"+id) {
		t.Fatal("previous grants were not restored")
	}
	s.mysqlSyncer = oldSync
	s.refreshDynamicPolicies(t.Context())
	scopePolicy(t, s, id, "app", "other")
}

// Opt-in test against an isolated, disposable MySQL 8 instance on localhost.
func TestLiveMySQLDynamicGrants(t *testing.T) {
	pass := os.Getenv("AGW_TEST_MYSQL_ROOT_PASSWORD")
	if pass == "" {
		t.Skip("requires disposable MySQL")
	}
	port, err := strconv.Atoi(os.Getenv("AGW_TEST_MYSQL_PORT"))
	if err != nil {
		t.Fatal(err)
	}
	open := func(user, pw string) *sql.DB {
		cfg := mysql.NewConfig()
		cfg.User, cfg.Passwd, cfg.Net, cfg.Addr = user, pw, "tcp", fmt.Sprintf("127.0.0.1:%d", port)
		c, err := sql.Open("mysql", cfg.FormatDSN())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	admin := open("root", pass)
	exec := func(q string) {
		t.Helper()
		if _, err := admin.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"agw_first", "agw_outside"} {
		exec("CREATE DATABASE " + name)
		t.Cleanup(func() { admin.Exec("DROP DATABASE IF EXISTS " + name) })
		exec("CREATE TABLE " + name + ".orders(id int)")
	}
	s, request, payload := scopeFixture(t, "agw_first,agw_second,mysql", port, pass)
	payload["rules_json"] = `{"database_mode":"current","allowed_statements":["SELECT","INSERT"]}`
	id := request("POST", "policies", payload, 201)
	t.Cleanup(func() { request("DELETE", "policies/"+id, nil, 200) })
	p := scopePolicy(t, s, id, "agw_first")
	sec, _, err := executor.DecryptPolicyMySQLSecret(s.cipher, &p)
	if err != nil {
		t.Fatal(err)
	}
	ro, rw := open(sec.ROUser, sec.ROPass), open(sec.RWUser, sec.RWPass)
	check := func(c *sql.DB, q string, allow bool) {
		t.Helper()
		_, err := c.Exec(q)
		if (err == nil) != allow {
			t.Fatalf("%s allow=%t err=%v", q, allow, err)
		}
	}
	check(ro, "SELECT * FROM agw_first.orders", true)
	check(ro, "SELECT * FROM mysql.user", false)
	check(ro, "SELECT * FROM agw_outside.orders", false)
	exec("CREATE DATABASE agw_second")
	t.Cleanup(func() { admin.Exec("DROP DATABASE IF EXISTS agw_second") })
	exec("CREATE TABLE agw_second.orders(id int)")
	s.refreshDynamicPolicies(t.Context())
	scopePolicy(t, s, id, "agw_first")
	check(ro, "SELECT * FROM agw_second.orders", false)
	request("PUT", "policies/"+id, scopeBody{"rules_json": `{"database_mode":"dynamic","allowed_statements":["SELECT","INSERT"]}`}, 200)
	scopePolicy(t, s, id, "agw_first", "agw_second")
	check(ro, "SELECT * FROM agw_second.orders", true)
	check(rw, "INSERT INTO agw_second.orders VALUES(1)", true)
	check(rw, "INSERT INTO agw_outside.orders VALUES(1)", false)
	exec("DROP DATABASE agw_second")
	s.refreshDynamicPolicies(t.Context())
	scopePolicy(t, s, id, "agw_first")
	exec("CREATE DATABASE agw_second")
	exec("CREATE TABLE agw_second.orders(id int)")
	check(ro, "SELECT * FROM agw_second.orders", false)
	s.refreshDynamicPolicies(t.Context())
	scopePolicy(t, s, id, "agw_first", "agw_second")
	check(ro, "SELECT * FROM agw_second.orders", true)
	request("PUT", "policies/"+id, scopeBody{"rules_json": `{"database_mode":"selected","allowed_databases":["agw_second"],"allowed_statements":["SELECT","INSERT"]}`}, 200)
	s.refreshDynamicPolicies(t.Context())
	scopePolicy(t, s, id, "agw_second")
	check(ro, "SELECT * FROM agw_first.orders", false)
	check(ro, "SELECT * FROM agw_second.orders", true)
}
