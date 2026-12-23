package policy

import (
	"slices"
	"testing"
)

func TestDatabaseScopes(t *testing.T) {
	r := DefaultMySQLRORules()
	for _, scope := range []string{"", "one", "one,two"} {
		if _, err := r.Databases(scope, false); err == nil {
			t.Fatalf("missing selection accepted on %q", scope)
		}
		if _, err := r.Databases(scope, true); (err == nil) != (scope == "one") {
			t.Fatalf("unexpected legacy result on %q", scope)
		}
	}
	for _, invalid := range [][]string{{"*"}, {"one", "one"}, {"one", "outside"}, {"one,two"}, {""}, {"one`"}} {
		r.AllowedDatabases = invalid
		if _, err := r.Databases("one,two", false); err == nil {
			t.Fatalf("accepted %v", invalid)
		}
	}
	r.AllowedDatabases = []string{"two", "one"}
	r.AllowedTables = []string{"one.orders", "two.items", "common"}
	r.BlockedTables = []string{"one.common"}
	for _, scope := range []string{"", "one, two, three"} {
		names, err := r.Databases(scope, false)
		if err != nil || !slices.Equal(names, r.AllowedDatabases) {
			t.Fatal(names, err)
		}
	}
	if local := r.ForDatabase("two"); !slices.Equal(local.AllowedTables, []string{"items", "common"}) || len(local.BlockedTables) != 0 {
		t.Fatal(local)
	}
	for query, allow := range map[string]bool{
		"SELECT * FROM items JOIN one.orders ON items.id=orders.id": true,
		"SELECT * FROM orders":         false,
		"SELECT * FROM outside.common": false,
		"SELECT * FROM one.common":     false,
		"SELECT * FROM common":         true,
		"SHOW TABLES FROM outside":     false,
	} {
		if ev := EvaluateMySQL(query, r); (ev.Decision == DecisionAllow) != allow {
			t.Errorf("%s: %+v", query, ev)
		}
	}
	r.BlockedTables = []string{"outside.secret"}
	if _, err := r.Databases("", false); err == nil {
		t.Fatal("accepted foreign table")
	}
}

func TestCaseDistinctDatabaseRules(t *testing.T) {
	r, err := ParseMySQLRules(`{"allowed_statements":["SELECT"],"allowed_databases":["Sales","sales"],"blocked_tables":["Sales.secret","sales.secret","Sales.private"],"allowed_tables":["Sales.orders","sales.orders","sales.private"]}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range r.AllowedDatabases {
		local := r.ForDatabase(name)
		if !slices.Contains(local.BlockedTables, "secret") || !slices.Contains(local.AllowedTables, "orders") {
			t.Errorf("%s: %+v", name, local)
		}
	}
	for _, tc := range []struct {
		table string
		allow bool
	}{{"Sales.private", false}, {"sales.private", true}, {"SALES.orders", false}, {"sales.secret", false}, {"Sales.secret", false}} {
		ev := EvaluateMySQL("SELECT * FROM "+tc.table, r)
		if (ev.Decision == DecisionAllow) != tc.allow {
			t.Errorf("%s: %+v", tc.table, ev)
		}
	}
}

func TestShowExplicitDatabase(t *testing.T) {
	r := DefaultMySQLRORules()
	r.AllowedDatabases = []string{"sales", "reports"}
	r.AllowedTables = []string{"sales.orders", "reports.summary", "reports.orders"}
	r.BlockedTables = []string{"reports.orders"}
	for _, q := range []string{"SHOW COLUMNS FROM reports.summary", "SHOW COLUMNS FROM summary FROM reports", "SHOW FULL COLUMNS IN `summary` IN `reports` LIKE 'id'", "SHOW INDEX FROM summary IN reports", "SHOW KEYS IN summary FROM reports"} {
		ev := EvaluateMySQL(q, r)
		if ev.Decision != DecisionAllow || !slices.Equal(ev.Tables, []string{"reports.summary"}) {
			t.Errorf("%s: %+v", q, ev)
		}
	}
	for _, q := range []string{"SHOW TABLES FROM outside LIKE 'orders'", "SHOW COLUMNS FROM orders FROM reports", "SHOW INDEX FROM orders IN outside", "SHOW COLUMNS FROM orders FROM mysql", "SHOW COLUMNS FROM sales.orders FROM reports"} {
		if ev := EvaluateMySQL(q, r); ev.Decision != DecisionDeny {
			t.Errorf("%s: %+v", q, ev)
		}
	}
}

func TestLegacySingleDatabaseCase(t *testing.T) {
	r := DefaultMySQLRORules()
	r.AllowedTables = []string{"Sales.orders"}
	r.BlockedTables = []string{"SALES.secret"}
	names, err := r.Databases("sales", true)
	if err != nil || !slices.Equal(names, []string{"sales"}) {
		t.Fatal(names, err)
	}
	bound, err := r.BindDatabases("sales")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = bound.BindDatabases("sales"); err != nil {
		t.Fatal("revalidation failed", err)
	}
	if ev := EvaluateMySQL("SELECT * FROM orders", bound); ev.Decision != DecisionAllow {
		t.Fatal(ev)
	}
	if ev := EvaluateMySQL("SELECT * FROM secret", bound); ev.RuleHit != "mysql.blocked_table" {
		t.Fatal(ev)
	}
	local := r.ForDatabase("sales")
	if !slices.Equal(local.AllowedTables, []string{"orders"}) || !slices.Equal(local.BlockedTables, []string{"secret"}) {
		t.Fatal(local)
	}
	r.AllowedDatabases = []string{"sales"}
	if _, err := r.Databases("sales", true); err == nil {
		t.Fatal("explicit scope must match exactly")
	}
	r.AllowedDatabases = nil
	if _, err := r.Databases("other", true); err == nil {
		t.Fatal("foreign database accepted")
	}
}

func TestDatabaseModeExpansion(t *testing.T) {
	if _, err := ParseMySQLRules(`{"database_mode":"invalid"}`); err == nil {
		t.Fatal("unknown mode accepted")
	}
	visible := []string{"mysql", "sys", "information_schema", "PERFORMANCE_SCHEMA", "Sales", "sales", "orders", "orders", "bad.name"}
	for _, mode := range []string{DatabaseCurrent, DatabaseDynamic} {
		r, err := ParseMySQLRules(`{"database_mode":"` + mode + `","allowed_statements":["SELECT"]}`)
		if err != nil {
			t.Fatal(err)
		}
		check := func(scope string, prior, want []string) {
			t.Helper()
			got, err := r.ExpandDatabases(scope, visible, prior)
			if err != nil || !slices.Equal(got.AllowedDatabases, want) {
				t.Errorf("%s %q want %v, got %v: %v", mode, scope, want, got.AllowedDatabases, err)
			}
		}
		check("", nil, []string{"Sales", "orders", "sales"})
		check("orders,Sales,mysql,missing", []string{"outside", "Sales"}, []string{"Sales", "orders"})
		r.BlockSystemSchemas = false
		check("sales,mysql", nil, []string{"sales", "mysql"})
	}
	r := DefaultMySQLRORules()
	r.DatabaseMode = DatabaseCurrent
	if _, err := r.ExpandDatabases("", []string{"sys"}, nil); err == nil {
		t.Fatal("accepted empty snapshot")
	}
	r.DatabaseMode = DatabaseDynamic
	r.AllowedTables = []string{"Sales.orders"}
	r, err := r.ExpandDatabases("Sales,sales", []string{"sales"}, nil)
	if err != nil || len(r.AllowedDatabases) != 0 {
		t.Fatal(r, err)
	}
	if _, err = r.BindDatabases("Sales"); err == nil {
		t.Fatal("empty dynamic list fell back to legacy database")
	}
	if ev := EvaluateMySQL("SELECT * FROM Sales.orders", r); ev.Decision != DecisionDeny {
		t.Fatal(ev)
	}
	r, err = r.ExpandDatabases("Sales,sales", visible, nil)
	if err != nil || !slices.Equal(r.AllowedDatabases, []string{"Sales"}) {
		t.Fatal(r, err)
	}
	r.BlockedTables = []string{"outside.customers"}
	if _, err = r.ExpandDatabases("Sales,sales", visible, nil); err == nil {
		t.Fatal("accepted out-of-scope table rule")
	}
}
