package executor

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/policy"
)

type stubQueryHandler func(query string) (driver.Rows, driver.Result, error)

type stubMySQLDriver struct {
	mu      sync.Mutex
	handler stubQueryHandler
	opens   atomic.Int64
}

func (d *stubMySQLDriver) Open(name string) (driver.Conn, error) {
	d.opens.Add(1)
	return &stubMySQLConn{drv: d}, nil
}

type stubMySQLConn struct{ drv *stubMySQLDriver }

func (c *stubMySQLConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (c *stubMySQLConn) Close() error                        { return nil }
func (c *stubMySQLConn) Begin() (driver.Tx, error)           { return nil, errors.New("unsupported") }
func (c *stubMySQLConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.drv.mu.Lock()
	h := c.drv.handler
	c.drv.mu.Unlock()
	if h == nil {
		return driver.RowsAffected(0), nil
	}
	_, res, err := h(query)
	if err != nil {
		return nil, err
	}
	if res == nil {
		return driver.RowsAffected(0), nil
	}
	return res, nil
}
func (c *stubMySQLConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.drv.mu.Lock()
	h := c.drv.handler
	c.drv.mu.Unlock()
	if h == nil {
		return &stubRows{}, nil
	}
	rows, _, err := h(query)
	return rows, err
}

type stubRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *stubRows) Columns() []string { return r.cols }
func (r *stubRows) Close() error      { return nil }
func (r *stubRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

var (
	stubDrvOnce sync.Once
	stubDrv     = &stubMySQLDriver{}
)

func useStubMySQLDriver(t *testing.T, handler stubQueryHandler) *stubMySQLDriver {
	t.Helper()
	stubDrvOnce.Do(func() {
		sql.Register("stub_mysql_exec_test", stubDrv)
	})
	prev := mysqlDriverName
	mysqlDriverName = "stub_mysql_exec_test"
	stubDrv.opens.Store(0)
	stubDrv.mu.Lock()
	stubDrv.handler = handler
	stubDrv.mu.Unlock()
	t.Cleanup(func() {
		mysqlDriverName = prev
	})
	return stubDrv
}

func testCipher(t *testing.T) *crypto.Cipher {
	t.Helper()
	key, _ := crypto.ParseMasterKey("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	c, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	return c
}

func encryptPolSecret(t *testing.T, c *crypto.Cipher, polID string, sec db.MySQLProvisionedSecret) string {
	t.Helper()
	b, _ := json.Marshal(sec)
	enc, err := c.Encrypt(b, "policy:"+polID)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	return enc
}

func TestExecuteMySQLWriteOnlyPolicyAndROGuard(t *testing.T) {
	c := testCipher(t)
	inst := &db.MySQLInstance{ID: "m1", Host: "127.0.0.1", Port: 3306, DefaultDB: "demo", Ready: true}
	pol := &db.Policy{
		ID:                   "p-writeonly",
		ProvisionedSecretEnc: encryptPolSecret(t, c, "p-writeonly", db.MySQLProvisionedSecret{RWUser: "agw_rw_1", RWPass: "rw-secret"}),
	}
	drv := useStubMySQLDriver(t, func(query string) (driver.Rows, driver.Result, error) {
		if strings.HasPrefix(strings.ToUpper(query), "INSERT ") {
			return nil, driver.RowsAffected(1), nil
		}
		return nil, driver.RowsAffected(0), nil
	})

	// #43: Pure write policy MUST succeed on useRW=true without requiring ROUser.
	res, err := ExecuteMySQL(context.Background(), c, inst, pol, "INSERT INTO orders (id) VALUES (1)", true, policy.DefaultMySQLRWApprovalRules())
	if err != nil {
		t.Fatalf("expected pure write policy ExecuteMySQL(useRW=true) to succeed, got %v", err)
	}
	if res.AffectedRows != 1 || res.UsedAccount != "agw_rw_1" {
		t.Fatalf("unexpected write result: %+v", res)
	}
	if drv.opens.Load() == 0 {
		t.Fatal("expected stub driver to open connection for write-only policy")
	}

	// #35: Schema and RO query MUST fail BEFORE opening any connection when ROUser is empty.
	drv.opens.Store(0)
	if _, err := GetMySQLSchema(context.Background(), c, inst, pol, "", policy.DefaultMySQLRORules()); err == nil {
		t.Fatal("expected GetMySQLSchema to reject write-only policy")
	}
	if _, err := ExecuteMySQL(context.Background(), c, inst, pol, "SELECT 1", false, policy.DefaultMySQLRORules()); err == nil {
		t.Fatal("expected ExecuteMySQL(useRW=false) to reject write-only policy")
	}
	if drv.opens.Load() != 0 {
		t.Fatalf("expected 0 DB connections for missing RO account, got %d", drv.opens.Load())
	}
}

func TestExecuteMySQLDupColumnsTruncationAndSchemaError(t *testing.T) {
	c := testCipher(t)
	inst := &db.MySQLInstance{ID: "m2", Host: "127.0.0.1", Port: 3306, DefaultDB: "demo", Ready: true}
	pol := &db.Policy{
		ID:                   "p-ro",
		ProvisionedSecretEnc: encryptPolSecret(t, c, "p-ro", db.MySQLProvisionedSecret{ROUser: "agw_ro_2", ROPass: "ro-secret"}),
	}
	rules := policy.DefaultMySQLRORules()
	rules.MaxResultBytes = 80

	// #17: Columns [id, id, id_2] must produce 3 globally unique keys, and truncated row JSON <= 80 bytes.
	useStubMySQLDriver(t, func(query string) (driver.Rows, driver.Result, error) {
		if strings.HasPrefix(strings.ToUpper(query), "SELECT ") {
			return &stubRows{
				cols: []string{"id", "id", "id_2"},
				data: [][]driver.Value{{int64(1), int64(2), strings.Repeat("x", 200)}},
			}, nil, nil
		}
		return nil, driver.RowsAffected(0), nil
	})
	res, err := ExecuteMySQL(context.Background(), c, inst, pol, "SELECT id, id, id_2 FROM t", false, rules)
	if err != nil {
		t.Fatalf("ExecuteMySQL: %v", err)
	}
	seenCols := map[string]bool{}
	for _, col := range res.Columns {
		seenCols[col] = true
	}
	if len(res.Columns) != 3 || len(seenCols) != 3 {
		t.Fatalf("expected 3 unique columns for [id, id, id_2], got %v", res.Columns)
	}
	if !res.Truncated || len(res.Rows) != 1 {
		t.Fatalf("expected truncated single row, got truncated=%v rows=%d", res.Truncated, len(res.Rows))
	}
	rawJSON, _ := json.Marshal(res.Rows)
	if len(rawJSON) > 80 {
		t.Fatalf("expected truncated rows JSON array <= 80 bytes, got %d bytes: %s", len(rawJSON), string(rawJSON))
	}

	// #17: Multi-row JSON array framing (brackets + commas) must also stay <= 80 bytes.
	useStubMySQLDriver(t, func(query string) (driver.Rows, driver.Result, error) {
		if strings.HasPrefix(strings.ToUpper(query), "SELECT ") {
			return &stubRows{
				cols: []string{"name"},
				data: [][]driver.Value{
					{strings.Repeat("a", 25)},
					{strings.Repeat("b", 25)},
					{strings.Repeat("c", 25)},
				},
			}, nil, nil
		}
		return nil, driver.RowsAffected(0), nil
	})
	multiRes, err := ExecuteMySQL(context.Background(), c, inst, pol, "SELECT name FROM t", false, rules)
	if err != nil {
		t.Fatalf("ExecuteMySQL multi-row: %v", err)
	}
	multiJSON, _ := json.Marshal(multiRes.Rows)
	if !multiRes.Truncated || len(multiJSON) > 80 {
		t.Fatalf("#17 expected multi-row JSON array truncated and <= 80 bytes, got truncated=%v len=%d json=%s", multiRes.Truncated, len(multiJSON), string(multiJSON))
	}

	// #17: Ultra-small max_result_bytes (10 < len(`{"_truncated_row":""}`)) must not exceed maxBytes.
	tinyRules := policy.DefaultMySQLRORules()
	tinyRules.MaxResultBytes = 10
	useStubMySQLDriver(t, func(query string) (driver.Rows, driver.Result, error) {
		if strings.HasPrefix(strings.ToUpper(query), "SELECT ") {
			return &stubRows{cols: []string{"id"}, data: [][]driver.Value{{int64(1234567890)}}}, nil, nil
		}
		return nil, driver.RowsAffected(0), nil
	})
	tinyRes, err := ExecuteMySQL(context.Background(), c, inst, pol, "SELECT id FROM t", false, tinyRules)
	if err != nil {
		t.Fatalf("ExecuteMySQL tiny maxBytes: %v", err)
	}
	if !tinyRes.Truncated || len(tinyRes.Rows) != 0 {
		t.Fatalf("expected truncated=true and 0 rows for maxBytes=10, got truncated=%v rows=%+v", tinyRes.Truncated, tinyRes.Rows)
	}

	// #17: SHOW COLUMNS error must be returned rather than silently skipped.
	useStubMySQLDriver(t, func(query string) (driver.Rows, driver.Result, error) {
		if strings.EqualFold(query, "SHOW TABLES") {
			return &stubRows{cols: []string{"Tables_in_demo"}, data: [][]driver.Value{{"orders"}}}, nil, nil
		}
		if strings.HasPrefix(strings.ToUpper(query), "SHOW COLUMNS ") {
			return nil, nil, errors.New("access denied for columns")
		}
		return nil, driver.RowsAffected(0), nil
	})
	if _, err := GetMySQLSchema(context.Background(), c, inst, pol, "", policy.DefaultMySQLRORules()); err == nil {
		t.Fatal("expected GetMySQLSchema to propagate SHOW COLUMNS error")
	}
}

func TestSchemaFilterDatabaseCase(t *testing.T) {
	blocked := []string{"Sales.secret"}
	if isTableHidden("sales", "secret", nil, blocked) || !isTableHidden("Sales", "secret", nil, blocked) {
		t.Fatal("schema filter conflated Sales and sales")
	}
	if !isTableHidden("sales", "orders", []string{"Sales.orders"}, nil) {
		t.Fatal("foreign allowlist entry matched")
	}
}
