package provision

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/policy"

	"github.com/go-sql-driver/mysql"
)

var mysqlDriverName = "mysql"

var reSafeMySQLIdent = regexp.MustCompile(`^[a-zA-Z0-9_$-]+$`)

type MySQLProvisionResult struct {
	ServerVersion string `json:"server_version"`
	LatencyMs     int64  `json:"latency_ms"`
	Message       string `json:"message"`
}

func buildDSN(host string, port int, user, pass, dbName string, timeout time.Duration) string {
	cfg := mysql.NewConfig()
	cfg.User = user
	cfg.Passwd = pass
	cfg.Net = "tcp"
	cfg.Addr = fmt.Sprintf("%s:%d", host, port)
	cfg.DBName = dbName
	cfg.Timeout = timeout
	cfg.ReadTimeout = timeout
	cfg.WriteTimeout = timeout
	cfg.ParseTime = true
	cfg.MultiStatements = false
	cfg.Params = map[string]string{"charset": "utf8mb4"}
	return cfg.FormatDSN()
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func sqlQuoteStr(s string) string {
	return "'" + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `'`, `''`) + "'"
}

func policyShortID(policyID string) string {
	cleaned := strings.ReplaceAll(policyID, "-", "")
	if len(cleaned) > 10 {
		cleaned = cleaned[:10]
	}
	return strings.ToLower(cleaned)
}

func openAdminDB(ctx context.Context, inst *db.MySQLInstance, adminPass string) (*sql.DB, error) {
	if !reSafeMySQLIdent.MatchString(inst.DefaultDB) {
		return nil, fmt.Errorf("非法的默认数据库名: %q", inst.DefaultDB)
	}
	dsn := buildDSN(inst.Host, inst.Port, inst.AdminUser, adminPass, inst.DefaultDB, 10*time.Second)
	conn, err := sql.Open(mysqlDriverName, dsn)
	if err != nil {
		return nil, errors.New(crypto.RedactSecrets(err.Error(), adminPass))
	}
	conn.SetMaxOpenConns(1)
	if err := conn.PingContext(ctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("MySQL 管理连接失败: %s", crypto.RedactSecrets(err.Error(), adminPass))
	}
	return conn, nil
}

// ProvisionMySQLInstance verifies connectivity, default_db existence, and that AdminUser
// has CREATE USER / GRANT / DROP USER privileges required for native per-policy isolation.
func ProvisionMySQLInstance(ctx context.Context, inst *db.MySQLInstance, adminPass string) (*MySQLProvisionResult, error) {
	if strings.TrimSpace(inst.DefaultDB) == "" {
		return nil, errors.New("MySQL 实例必须指定 default_db（用于按库/表精确授权）")
	}
	pctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	start := time.Now()

	conn, err := openAdminDB(pctx, inst, adminPass)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	var version string
	if err := conn.QueryRowContext(pctx, "SELECT VERSION()").Scan(&version); err != nil {
		return nil, fmt.Errorf("读取 MySQL 版本失败: %s", crypto.RedactSecrets(err.Error(), adminPass))
	}

	probeUser := "agw_probe_" + randomHex(4)
	probePass, err := crypto.RandomPassword(20)
	if err != nil {
		return nil, err
	}
	defer func() {
		_, _ = conn.ExecContext(context.Background(), fmt.Sprintf("DROP USER IF EXISTS '%s'@'%%'", probeUser))
	}()

	createSQL := fmt.Sprintf("CREATE USER '%s'@'%%' IDENTIFIED BY %s", probeUser, sqlQuoteStr(probePass))
	if _, err := conn.ExecContext(pctx, createSQL); err != nil {
		return nil, fmt.Errorf("目标 MySQL 管理账号缺少 CREATE USER 权限（无法纳管）: %s", crypto.RedactSecrets(err.Error(), adminPass, probePass))
	}
	grantSQL := fmt.Sprintf("GRANT SELECT ON `%s`.* TO '%s'@'%%'", inst.DefaultDB, probeUser)
	if _, err := conn.ExecContext(pctx, grantSQL); err != nil {
		return nil, fmt.Errorf("目标 MySQL 管理账号缺少 GRANT 权限（无法纳管）: %s", crypto.RedactSecrets(err.Error(), adminPass, probePass))
	}
	if _, err := conn.ExecContext(pctx, fmt.Sprintf("DROP USER IF EXISTS '%s'@'%%'", probeUser)); err != nil {
		return nil, fmt.Errorf("目标 MySQL 管理账号缺少 DROP USER 权限: %s", crypto.RedactSecrets(err.Error(), adminPass))
	}

	return &MySQLProvisionResult{
		ServerVersion: version,
		LatencyMs:     time.Since(start).Milliseconds(),
		Message:       fmt.Sprintf("纳管成功：MySQL %s，已确认库 `%s` 及自动建号/授权权限", version, inst.DefaultDB),
	}, nil
}

func buildBlockedTableSet(defaultDB string, blockedList []string) (map[string]bool, error) {
	blocked := make(map[string]bool, len(blockedList))
	for _, b := range blockedList {
		if strings.TrimSpace(b) == "" {
			continue
		}
		dbPart, tblPart, err := policy.ParseMySQLTableName(b)
		if err != nil {
			return nil, fmt.Errorf("禁止表 %q 无效: %w", b, err)
		}
		if dbPart != "" && !strings.EqualFold(dbPart, defaultDB) {
			return nil, fmt.Errorf("禁止表 %q 不属于当前默认数据库 %q", b, defaultDB)
		}
		blocked[strings.ToLower(tblPart)] = true
	}
	return blocked, nil
}

func resolveStaticAllowedTables(defaultDB string, allowedList, blockedList []string) ([]string, error) {
	blocked, err := buildBlockedTableSet(defaultDB, blockedList)
	if err != nil {
		return nil, err
	}
	tables := make([]string, 0, len(allowedList))
	seen := make(map[string]bool, len(allowedList))
	for _, a := range allowedList {
		if strings.TrimSpace(a) == "" {
			continue
		}
		dbPart, tblPart, err := policy.ParseMySQLTableName(a)
		if err != nil {
			return nil, fmt.Errorf("允许表 %q 无效: %w", a, err)
		}
		if dbPart != "" && !strings.EqualFold(dbPart, defaultDB) {
			return nil, fmt.Errorf("允许表 %q 不属于当前默认数据库 %q", a, defaultDB)
		}
		if blocked[strings.ToLower(tblPart)] {
			continue
		}
		key := strings.ToLower(tblPart)
		if seen[key] {
			continue
		}
		seen[key] = true
		tables = append(tables, tblPart)
	}
	return tables, nil
}

func resolveGrantTables(ctx context.Context, conn *sql.DB, defaultDB string, rules policy.MySQLRules) ([]string, bool, error) {
	if len(rules.AllowedTables) > 0 {
		tables, err := resolveStaticAllowedTables(defaultDB, rules.AllowedTables, rules.BlockedTables)
		if err != nil {
			return nil, false, err
		}
		return tables, true, nil
	}

	blocked, err := buildBlockedTableSet(defaultDB, rules.BlockedTables)
	if err != nil {
		return nil, false, err
	}
	if len(blocked) == 0 {
		return nil, false, nil // Grant on `db`.*
	}

	rows, err := conn.QueryContext(ctx, fmt.Sprintf("SHOW FULL TABLES FROM `%s`", defaultDB))
	if err != nil {
		return nil, false, fmt.Errorf("查询数据库表清单失败: %w", err)
	}
	defer rows.Close()

	var tables []string
	for rows.Next() {
		var name, tblType string
		if err := rows.Scan(&name, &tblType); err != nil {
			return nil, false, fmt.Errorf("扫描数据库表清单失败: %w", err)
		}
		if blocked[strings.ToLower(name)] {
			continue
		}
		if reSafeMySQLIdent.MatchString(name) {
			tables = append(tables, name)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("遍历数据库表清单失败: %w", err)
	}
	return tables, true, nil
}

// PolicyMySQLUserNames returns the legacy deterministic native MySQL usernames for a policy.
func PolicyMySQLUserNames(policyID string) (roUser, rwUser string) {
	sid := policyShortID(policyID)
	return "agw_ro_" + sid, "agw_rw_" + sid
}

var rePolicyGenSuffix = regexp.MustCompile(`^agw_(?:ro|rw)_[a-z0-9]+_([0-9a-f]{4}|[0-9a-f]{12})$`)

// resolvePolicyMySQLUserNames preserves the existing generation suffix (or legacy name)
// on update. New generations use a longer suffix and still fit the MySQL username limit.
func resolvePolicyMySQLUserNames(policyID string, existing *db.MySQLProvisionedSecret) (roUser, rwUser string) {
	ro, rw := PolicyMySQLUserNames(policyID)
	if existing == nil {
		suffix := "_" + randomHex(6)
		return ro + suffix, rw + suffix
	}
	// Only an exact legacy name proves a legacy generation.
	if existing.ROUser == "" && existing.RWUser == "" {
		return "", ""
	}
	name := existing.ROUser
	if name == "" {
		name = existing.RWUser
	}
	if m := rePolicyGenSuffix.FindStringSubmatch(name); len(m) == 2 {
		ro += "_" + m[1]
		rw += "_" + m[1]
	}
	if (existing.ROUser != "" && existing.ROUser != ro) || (existing.RWUser != "" && existing.RWUser != rw) {
		return "", ""
	}
	return ro, rw
}

// ValidPolicyUsers verifies the policy, role and generation of every named account.
func ValidPolicyUsers(id, ro, rw string) bool {
	if strings.TrimSpace(id) == "" {
		return false
	}
	user, _ := resolvePolicyMySQLUserNames(id, &db.MySQLProvisionedSecret{ROUser: ro, RWUser: rw})
	return user != ""
}

// PlanMySQLUsers fixes the generation before any remote change. The caller can
// compensate a partial grant even if SyncMySQLPolicyUsers returns an error.
func PlanMySQLUsers(policyID string, rules policy.MySQLRules, existing *db.MySQLProvisionedSecret) *db.MySQLProvisionedSecret {
	ro, rw := resolvePolicyMySQLUserNames(policyID, existing)
	plan := &db.MySQLProvisionedSecret{}
	if len(roPrivileges(rules)) > 0 || (existing != nil && existing.ROUser != "") {
		plan.ROUser = ro
	}
	if len(dmlPrivileges(rules)) > 0 || (existing != nil && existing.RWUser != "") {
		plan.RWUser = rw
	}
	return plan
}

// HasMySQLPrivileges reports whether the rules require any native account.
func HasMySQLPrivileges(rules policy.MySQLRules) bool {
	return len(roPrivileges(rules)) != 0 || len(dmlPrivileges(rules)) != 0
}

func roPrivileges(rules policy.MySQLRules) []string {
	for _, s := range append(append([]string(nil), rules.AllowedStatements...), rules.ApprovalStatements...) {
		switch strings.ToUpper(strings.TrimSpace(s)) {
		case "SELECT", "SHOW", "DESCRIBE", "EXPLAIN":
			return []string{"SELECT"}
		}
	}
	return nil
}

func dmlPrivileges(rules policy.MySQLRules) []string {
	want := map[string]bool{}
	for _, s := range append(append([]string(nil), rules.AllowedStatements...), rules.ApprovalStatements...) {
		u := strings.ToUpper(strings.TrimSpace(s))
		if u == "INSERT" || u == "UPDATE" || u == "DELETE" {
			want[u] = true
		}
	}
	if len(want) == 0 {
		return nil
	}
	var privs []string
	// Only grant SELECT alongside DML when UPDATE or DELETE is allowed so WHERE
	// clauses can read filter columns on real MySQL servers (avoids ERROR 1143).
	if want["UPDATE"] || want["DELETE"] {
		privs = append(privs, "SELECT")
	}
	for _, p := range []string{"INSERT", "UPDATE", "DELETE"} {
		if want[p] {
			privs = append(privs, p)
		}
	}
	return privs
}

// ensureUser idempotently creates or updates a MySQL user and revokes any stale grants
// without dropping the account first (avoids leaving the user missing on partial failure).
func ensureUser(ctx context.Context, conn *sql.DB, user, pass string) error {
	quotedPass := sqlQuoteStr(pass)
	createSQL := fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%%' IDENTIFIED BY %s WITH MAX_USER_CONNECTIONS 4", user, quotedPass)
	if _, err := conn.ExecContext(ctx, createSQL); err != nil {
		return err
	}
	alterSQL := fmt.Sprintf("ALTER USER '%s'@'%%' IDENTIFIED BY %s WITH MAX_USER_CONNECTIONS 4", user, quotedPass)
	if _, err := conn.ExecContext(ctx, alterSQL); err != nil {
		return err
	}
	revokeSQL := fmt.Sprintf("REVOKE ALL PRIVILEGES, GRANT OPTION FROM '%s'@'%%'", user)
	if _, err := conn.ExecContext(ctx, revokeSQL); err != nil {
		var myErr *mysql.MySQLError
		if !errors.As(err, &myErr) || myErr.Number != 1141 {
			return err
		}
	}
	return nil
}

func grantOnScope(ctx context.Context, conn *sql.DB, defaultDB, user string, privs []string, tables []string, perTable bool) error {
	privClause := strings.Join(privs, ", ")
	if !perTable {
		_, err := conn.ExecContext(ctx, fmt.Sprintf("GRANT %s ON `%s`.* TO '%s'@'%%'", privClause, defaultDB, user))
		return err
	}
	for _, tbl := range tables {
		if _, err := conn.ExecContext(ctx, fmt.Sprintf("GRANT %s ON `%s`.`%s` TO '%s'@'%%'", privClause, defaultDB, tbl, user)); err != nil {
			return err
		}
	}
	return nil
}

// SyncMySQLPolicyUsers creates/updates isolated native MySQL accounts (`agw_ro_*` and optionally `agw_rw_*`)
// matching the exact tables and CRUD verbs permitted by rules.
func SyncMySQLPolicyUsers(ctx context.Context, inst *db.MySQLInstance, adminPass, policyID string, rules policy.MySQLRules, existing *db.MySQLProvisionedSecret) (*db.MySQLProvisionedSecret, error) {
	if !HasMySQLPrivileges(rules) {
		return nil, errors.New("无法为没有允许或审批操作的策略同步账号")
	}
	roUser, rwUser := resolvePolicyMySQLUserNames(policyID, existing)
	if roUser == "" || rwUser == "" {
		return nil, errors.New("无法核实专属账号所属策略或代次，已中止同步")
	}
	sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	conn, err := openAdminDB(sctx, inst, adminPass)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	tables, perTable, err := resolveGrantTables(sctx, conn, inst.DefaultDB, rules)
	if err != nil {
		return nil, err
	}

	out := &db.MySQLProvisionedSecret{}

	roPrivs := roPrivileges(rules)
	if len(roPrivs) == 0 {
		if _, err := conn.ExecContext(sctx, fmt.Sprintf("DROP USER IF EXISTS '%s'@'%%'", roUser)); err != nil {
			return nil, fmt.Errorf("回收旧只读账号 %s 失败: %s", roUser, crypto.RedactSecrets(err.Error(), adminPass))
		}
	} else {
		roPass := ""
		if existing != nil && existing.ROUser == roUser && existing.ROPass != "" {
			roPass = existing.ROPass
		} else {
			roPass, err = crypto.RandomPassword(24)
			if err != nil {
				return nil, err
			}
		}

		if err := ensureUser(sctx, conn, roUser, roPass); err != nil {
			return nil, fmt.Errorf("配置专属只读账号 %s 失败: %s", roUser, crypto.RedactSecrets(err.Error(), adminPass, roPass))
		}
		if !perTable || len(tables) > 0 {
			if err := grantOnScope(sctx, conn, inst.DefaultDB, roUser, roPrivs, tables, perTable); err != nil {
				return nil, fmt.Errorf("授予只读账号权限失败: %s", crypto.RedactSecrets(err.Error(), adminPass, roPass))
			}
		}
		out.ROUser = roUser
		out.ROPass = roPass
	}

	dmlPrivs := dmlPrivileges(rules)
	if len(dmlPrivs) == 0 {
		if _, err := conn.ExecContext(sctx, fmt.Sprintf("DROP USER IF EXISTS '%s'@'%%'", rwUser)); err != nil {
			return nil, fmt.Errorf("回收旧读写账号 %s 失败: %s", rwUser, crypto.RedactSecrets(err.Error(), adminPass))
		}
	} else {
		rwPass := ""
		if existing != nil && existing.RWUser == rwUser && existing.RWPass != "" {
			rwPass = existing.RWPass
		} else {
			rwPass, err = crypto.RandomPassword(24)
			if err != nil {
				return nil, err
			}
		}
		if err := ensureUser(sctx, conn, rwUser, rwPass); err != nil {
			return nil, fmt.Errorf("配置专属读写账号 %s 失败: %s", rwUser, crypto.RedactSecrets(err.Error(), adminPass, rwPass))
		}
		if !perTable || len(tables) > 0 {
			if err := grantOnScope(sctx, conn, inst.DefaultDB, rwUser, dmlPrivs, tables, perTable); err != nil {
				return nil, fmt.Errorf("授予读写账号权限失败: %s", crypto.RedactSecrets(err.Error(), adminPass, rwPass))
			}
		}
		out.RWUser = rwUser
		out.RWPass = rwPass
	}

	_, _ = conn.ExecContext(sctx, "FLUSH PRIVILEGES")
	return out, nil
}

// MySQLDropError records which exact policy account(s) failed to drop so partial
// RO/RW cleanup failures can be tracked and retried accurately.
type MySQLDropError struct {
	FailedRO bool
	FailedRW bool
	ROUser   string
	RWUser   string
	Err      error
}

func (e *MySQLDropError) Error() string {
	return e.Err.Error()
}

func (e *MySQLDropError) Unwrap() error {
	return e.Err
}

// DropMySQLUsers removes only the specified auto-provisioned accounts and returns
// a *MySQLDropError indicating which exact account(s) failed.
func DropMySQLUsers(ctx context.Context, inst *db.MySQLInstance, adminPass string, users []string) error {
	targets := make([]string, 0, len(users))
	seen := make(map[string]bool, len(users))
	for _, u := range users {
		u = strings.TrimSpace(u)
		if u == "" || seen[strings.ToLower(u)] {
			continue
		}
		seen[strings.ToLower(u)] = true
		targets = append(targets, u)
	}
	if len(targets) == 0 {
		return nil
	}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := openAdminDB(dctx, inst, adminPass)
	if err != nil {
		return err
	}
	defer conn.Close()
	var errs []error
	failedRO, failedRW := false, false
	var roUser, rwUser string
	for _, u := range targets {
		if strings.HasPrefix(strings.ToLower(u), "agw_ro_") {
			roUser = u
		} else if strings.HasPrefix(strings.ToLower(u), "agw_rw_") {
			rwUser = u
		}
		if _, err := conn.ExecContext(dctx, fmt.Sprintf("DROP USER IF EXISTS '%s'@'%%'", u)); err != nil {
			if strings.HasPrefix(strings.ToLower(u), "agw_ro_") {
				failedRO = true
			} else if strings.HasPrefix(strings.ToLower(u), "agw_rw_") {
				failedRW = true
			} else {
				failedRO = true
				failedRW = true
			}
			errs = append(errs, fmt.Errorf("删除账号 %s 失败: %s", u, crypto.RedactSecrets(err.Error(), adminPass)))
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return &MySQLDropError{
		FailedRO: failedRO,
		FailedRW: failedRW,
		ROUser:   roUser,
		RWUser:   rwUser,
		Err:      errors.Join(errs...),
	}
}
