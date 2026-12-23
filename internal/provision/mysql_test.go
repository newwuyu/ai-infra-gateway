package provision

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/policy"
)

func TestDMLPrivilegesAndPolicyUserNames(t *testing.T) {
	roRules := policy.MySQLRules{
		AllowedStatements: []string{"SELECT", "SHOW"},
	}
	if got := roPrivileges(roRules); !reflect.DeepEqual(got, []string{"SELECT"}) {
		t.Fatalf("read-only rules should yield [SELECT], got %v", got)
	}
	if got := dmlPrivileges(roRules); len(got) != 0 {
		t.Fatalf("read-only rules should yield no DML privileges, got %v", got)
	}

	insertOnly := policy.MySQLRules{
		AllowedStatements: []string{"INSERT"},
	}
	if got := roPrivileges(insertOnly); len(got) != 0 {
		t.Fatalf("INSERT-only policy should yield no RO privileges, got %v", got)
	}
	if got := dmlPrivileges(insertOnly); !reflect.DeepEqual(got, []string{"INSERT"}) {
		t.Fatalf("INSERT-only policy should yield [INSERT] without SELECT, got %v", got)
	}

	rwRules := policy.MySQLRules{
		AllowedStatements:  []string{"SELECT", "INSERT"},
		ApprovalStatements: []string{"UPDATE", "DELETE"},
	}
	want := []string{"SELECT", "INSERT", "UPDATE", "DELETE"}
	if got := dmlPrivileges(rwRules); !reflect.DeepEqual(got, want) {
		t.Fatalf("expected %v (SELECT included for WHERE clauses), got %v", want, got)
	}

	updateOnly := policy.MySQLRules{
		ApprovalStatements: []string{"UPDATE"},
	}
	wantUp := []string{"SELECT", "UPDATE"}
	if got := dmlPrivileges(updateOnly); !reflect.DeepEqual(got, wantUp) {
		t.Fatalf("expected %v, got %v", wantUp, got)
	}

	// Reject cross-DB qualifiers in AllowedTables and BlockedTables (#34).
	if _, err := resolveStaticAllowedTables("orders", []string{"other_db.orders"}, nil); err == nil {
		t.Fatal("expected error rejecting cross-DB table qualifier in AllowedTables")
	}
	if _, err := resolveStaticAllowedTables("orders", []string{"orders.items"}, []string{"other_db.users"}); err == nil {
		t.Fatal("expected error rejecting cross-DB table qualifier in BlockedTables")
	}
	tables, err := resolveStaticAllowedTables("orders", []string{"`orders`.`items`", "users", "secret_tbl"}, []string{"orders.secret_tbl"})
	if err != nil {
		t.Fatalf("resolveStaticAllowedTables: %v", err)
	}
	if !reflect.DeepEqual(tables, []string{"items", "users"}) {
		t.Fatalf("expected [items users], got %v", tables)
	}

	roUser, rwUser := PolicyMySQLUserNames("12345678-90AB-cdef-1111-222222222222")
	if roUser != "agw_ro_1234567890" || rwUser != "agw_rw_1234567890" {
		t.Fatalf("unexpected usernames: ro=%q rw=%q", roUser, rwUser)
	}

	// #47: resolvePolicyMySQLUserNames generates a fresh suffix for new/re-enabled policies,
	// preserves existing generation suffix when updating active policy, and preserves legacy names without suffix.
	gRO, gRW := resolvePolicyMySQLUserNames("12345678-90AB-cdef-1111-222222222222", nil)
	if !rePolicyGenSuffix.MatchString(gRO) || !rePolicyGenSuffix.MatchString(gRW) {
		t.Fatalf("#47 expected gen-suffixed names, got ro=%q rw=%q", gRO, gRW)
	}
	if !strings.HasPrefix(gRO, "agw_ro_1234567890_") || !strings.HasPrefix(gRW, "agw_rw_1234567890_") {
		t.Fatalf("#47 unexpected prefix: ro=%q rw=%q", gRO, gRW)
	}
	sameRO, sameRW := resolvePolicyMySQLUserNames("12345678-90AB-cdef-1111-222222222222", &db.MySQLProvisionedSecret{ROUser: gRO})
	if sameRO != gRO || sameRW != gRW {
		t.Fatalf("#47 expected generation suffix preserved, got ro=%q rw=%q want ro=%q rw=%q", sameRO, sameRW, gRO, gRW)
	}
	legRO, legRW := resolvePolicyMySQLUserNames("12345678-90AB-cdef-1111-222222222222", &db.MySQLProvisionedSecret{ROUser: roUser})
	if legRO != roUser || legRW != rwUser {
		t.Fatalf("#47 expected legacy name preserved, got ro=%q rw=%q", legRO, legRW)
	}

	// A failed RO -> RO+RW change must track both users in the old generation.
	plan := PlanMySQLUsers("12345678-90AB-cdef-1111-222222222222", policy.MySQLRules{
		AllowedStatements: []string{"SELECT", "UPDATE"},
	}, &db.MySQLProvisionedSecret{ROUser: roUser + "_abcd"})
	if plan.ROUser != roUser+"_abcd" || plan.RWUser != rwUser+"_abcd" {
		t.Fatalf("wrong recovery subjects: %s, %s", plan.ROUser, plan.RWUser)
	}
	fresh := PlanMySQLUsers("12345678-90AB-cdef-1111-222222222222", roRules, nil)
	freshRO, _ := resolvePolicyMySQLUserNames("12345678-90AB-cdef-1111-222222222222", fresh)
	if fresh.ROUser == "" || fresh.ROUser != freshRO || fresh.RWUser != "" {
		t.Fatal("RO-only plan must match the provisioned username")
	}

	for _, pair := range [][2]string{{"", ""}, {"unknown", ""}, {rwUser, roUser}, {roUser + "_1111", rwUser + "_2222"}, {roUser, rwUser + "_2222"}, {roUser + "x_abcd", ""}} {
		if ValidPolicyUsers("12345678-90AB-cdef-1111-222222222222", pair[0], pair[1]) {
			t.Errorf("accepted mismatched users %q", pair)
		}
	}
	// #06: MySQLDropError preserves partial failure details.
	mde := &MySQLDropError{FailedRO: false, FailedRW: true, ROUser: roUser, RWUser: rwUser, Err: &mockErr{"rw drop failed"}}
	if mde.FailedRO || !mde.FailedRW || mde.Error() != "rw drop failed" {
		t.Fatalf("unexpected MySQLDropError state: %+v", mde)
	}
}

type mockErr struct{ msg string }

func (e *mockErr) Error() string { return e.msg }

func TestGrantScopeCaseDistinctBlockedTables(t *testing.T) {
	rules, err := policy.ParseMySQLRules(`{"allowed_databases":["Sales","sales"],"blocked_tables":["Sales.secret","sales.secret","Sales.internal"],"allowed_tables":["orders","secret","internal"]}`)
	if err != nil {
		t.Fatal(err)
	}
	for dbName, want := range map[string][]string{"Sales": {"orders"}, "sales": {"orders", "internal"}} {
		tables, perTable, err := resolveGrantTables(t.Context(), nil, dbName, rules.ForDatabase(dbName))
		if err != nil || !perTable || !reflect.DeepEqual(tables, want) {
			t.Fatalf("%s: tables=%v perTable=%t err=%v", dbName, tables, perTable, err)
		}
	}
}

func TestDatabaseCaseServerMode(t *testing.T) {
	if err := checkDatabaseCase([]string{"sales", "reports"}, nil); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []int{0, 1, 2} {
		err := checkDatabaseCase([]string{"Sales", "sales"}, func() (int, error) { return mode, nil })
		if (err == nil) != (mode == 0) {
			t.Errorf("mode %d: %v", mode, err)
		}
	}
	if err := checkDatabaseCase([]string{"Sales", "sales"}, func() (int, error) { return 0, errors.New("mode unavailable") }); err == nil {
		t.Fatal("unknown server mode must fail closed")
	}
}
