package executor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/policy"

	"github.com/go-sql-driver/mysql"
)

type MySQLQueryResult struct {
	Columns      []string         `json:"columns"`
	Rows         []map[string]any `json:"rows"`
	RowCount     int              `json:"row_count"`
	AffectedRows int64            `json:"affected_rows,omitempty"`
	Truncated    bool             `json:"truncated,omitempty"`
	UsedAccount  string           `json:"used_account"`
}

type TableColumnInfo struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Null    string `json:"null"`
	Key     string `json:"key"`
	Default any    `json:"default,omitempty"`
}

type MySQLSchemaResult struct {
	Database string                       `json:"database"`
	Tables   map[string][]TableColumnInfo `json:"tables"`
}

func DecryptMySQLAdminSecret(c *crypto.Cipher, inst *db.MySQLInstance) (*db.MySQLAdminSecret, []byte, error) {
	if inst.SecretEnc == "" {
		return &db.MySQLAdminSecret{}, nil, nil
	}
	raw, err := c.Decrypt(inst.SecretEnc, "mysql_inst:"+inst.ID)
	if err != nil {
		return nil, nil, err
	}
	var sec db.MySQLAdminSecret
	if err := json.Unmarshal(raw, &sec); err != nil {
		crypto.ZeroBytes(raw)
		return nil, nil, fmt.Errorf("unmarshal mysql admin secret: %w", err)
	}
	return &sec, raw, nil
}

func DecryptPolicyMySQLSecret(c *crypto.Cipher, pol *db.Policy) (*db.MySQLProvisionedSecret, []byte, error) {
	if pol.ProvisionedSecretEnc == "" {
		return nil, nil, errors.New("该策略尚未自动创建专属 MySQL 最小权限账号，请在后台重新保存策略")
	}
	raw, err := c.Decrypt(pol.ProvisionedSecretEnc, "policy:"+pol.ID)
	if err != nil {
		return nil, nil, err
	}
	var sec db.MySQLProvisionedSecret
	if err := json.Unmarshal(raw, &sec); err != nil {
		crypto.ZeroBytes(raw)
		return nil, nil, fmt.Errorf("unmarshal provisioned mysql secret: %w", err)
	}
	return &sec, raw, nil
}

func buildMySQLDSN(host string, port int, user, pass, defaultDB string, timeout time.Duration) string {
	cfg := mysql.NewConfig()
	cfg.User = user
	cfg.Passwd = pass
	cfg.Net = "tcp"
	cfg.Addr = fmt.Sprintf("%s:%d", host, port)
	cfg.DBName = defaultDB
	cfg.Timeout = timeout
	cfg.ReadTimeout = timeout
	cfg.WriteTimeout = timeout
	cfg.ParseTime = true
	cfg.MultiStatements = false
	cfg.Params = map[string]string{"charset": "utf8mb4"}
	return cfg.FormatDSN()
}

var mysqlDriverName = "mysql"

func resolveMySQLCreds(c *crypto.Cipher, inst *db.MySQLInstance, pol *db.Policy, useRW bool) (user, pass string, sec *db.MySQLProvisionedSecret, rawSec []byte, err error) {
	if !inst.Ready {
		return "", "", nil, nil, errors.New("该 MySQL 实例尚未通过纳管检测，禁止执行")
	}
	sec, rawSec, err = DecryptPolicyMySQLSecret(c, pol)
	if err != nil {
		return "", "", nil, nil, err
	}
	if useRW {
		if sec.RWUser == "" || sec.RWPass == "" {
			crypto.ZeroBytes(rawSec)
			return "", "", nil, nil, errors.New("该策略未配置专属写账号（请重新保存策略以同步 MySQL 授权）")
		}
		return sec.RWUser, sec.RWPass, sec, rawSec, nil
	}
	if sec.ROUser == "" || sec.ROPass == "" {
		crypto.ZeroBytes(rawSec)
		return "", "", nil, nil, errors.New("该策略未授予只读/元数据查询权限，无法读取数据或表结构")
	}
	return sec.ROUser, sec.ROPass, sec, rawSec, nil
}

// CheckMySQLCredentials verifies that the required RO or RW account exists and decrypts
// cleanly BEFORE consuming an approval ticket.
func CheckMySQLCredentials(c *crypto.Cipher, inst *db.MySQLInstance, pol *db.Policy, useRW bool) error {
	_, _, _, rawSec, err := resolveMySQLCreds(c, inst, pol, useRW)
	if rawSec != nil {
		crypto.ZeroBytes(rawSec)
	}
	return err
}

// ExecuteMySQL runs SQL strictly under the policy's auto-provisioned least-privilege account
// (`agw_ro_*` with SET SESSION TRANSACTION READ ONLY, or `agw_rw_*`). Never uses AdminUser.
func ExecuteMySQL(ctx context.Context, c *crypto.Cipher, inst *db.MySQLInstance, pol *db.Policy, sqlStr string, useRW bool, rules policy.MySQLRules) (*MySQLQueryResult, error) {
	user, pass, sec, rawSec, err := resolveMySQLCreds(c, inst, pol, useRW)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(rawSec)

	rules, err = rules.BindDatabases(inst.DefaultDB)
	if err != nil {
		return nil, err
	}
	database := rules.AllowedDatabases[0]
	timeout := time.Duration(rules.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := sql.Open(mysqlDriverName, buildMySQLDSN(inst.Host, inst.Port, user, pass, database, timeout))
	if err != nil {
		return nil, errors.New(crypto.RedactSecrets(err.Error(), pass, sec.ROPass, sec.RWPass))
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)

	cConn, err := conn.Conn(qctx)
	if err != nil {
		return nil, fmt.Errorf("MySQL 连接失败: %s", crypto.RedactSecrets(err.Error(), pass, sec.ROPass, sec.RWPass))
	}
	defer cConn.Close()
	if ms := int(timeout.Milliseconds()); ms > 0 {
		_, _ = cConn.ExecContext(qctx, fmt.Sprintf("SET SESSION max_execution_time = %d", ms))
	}
	if !useRW {
		// Double-lock read-only at session level alongside MySQL GRANT SELECT.
		// Fail closed if read-only mode cannot be set on this pinned session.
		if _, err := cConn.ExecContext(qctx, "SET SESSION TRANSACTION READ ONLY"); err != nil {
			return nil, fmt.Errorf("设置 MySQL 只读会话失败，已中止查询: %s", crypto.RedactSecrets(err.Error(), pass, sec.ROPass, sec.RWPass))
		}
	}

	if useRW {
		res, err := cConn.ExecContext(qctx, sqlStr)
		if err != nil {
			return nil, fmt.Errorf("SQL 执行失败: %s", crypto.RedactSecrets(err.Error(), pass, sec.ROPass, sec.RWPass))
		}
		affected, _ := res.RowsAffected()
		return &MySQLQueryResult{
			Columns:      []string{"affected_rows"},
			Rows:         []map[string]any{{"affected_rows": affected}},
			RowCount:     1,
			AffectedRows: affected,
			UsedAccount:  user,
		}, nil
	}

	rows, err := cConn.QueryContext(qctx, sqlStr)
	if err != nil {
		return nil, fmt.Errorf("SQL 查询失败: %s", crypto.RedactSecrets(err.Error(), pass, sec.ROPass, sec.RWPass))
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return nil, fmt.Errorf("读取列名失败: %v", err)
	}

	compiledMasks, err := compileMaskRules(rules.MaskColumns)
	if err != nil {
		return nil, fmt.Errorf("脱敏规则校验失败，已拒绝返回结果: %w", err)
	}
	outputCols := dedupeColumnNames(cols)
	colMaskStrategy := make([]string, len(cols))
	for i, col := range cols {
		for _, m := range compiledMasks {
			if m.re.MatchString(col) {
				colMaskStrategy[i] = m.strategy
				break
			}
		}
	}

	maxBytes := rules.MaxResultBytes
	if maxBytes <= 0 {
		maxBytes = 65536
	}
	approxBytes := 2 // account for JSON array brackets "[]"
	truncated := false
	resultRows := make([]map[string]any, 0, 32)

	for rows.Next() {
		rawVals := make([]any, len(cols))
		scanPtrs := make([]any, len(cols))
		for i := range rawVals {
			scanPtrs[i] = &rawVals[i]
		}
		if err := rows.Scan(scanPtrs...); err != nil {
			return nil, fmt.Errorf("读取行失败: %v", err)
		}
		rowMap := make(map[string]any, len(cols))
		for i := range cols {
			val := normalizeSQLValue(rawVals[i])
			if colMaskStrategy[i] != "" {
				if val != nil {
					val = crypto.MaskColumnValue(fmt.Sprint(val), colMaskStrategy[i])
				}
			} else if s, ok := val.(string); ok {
				val = crypto.RedactSecrets(s, pass, sec.ROPass, sec.RWPass)
			}
			rowMap[outputCols[i]] = val
		}
		b, _ := json.Marshal(rowMap)
		rowCost := len(b)
		if len(resultRows) > 0 {
			rowCost++ // account for JSON comma separator ","
		}
		if approxBytes+rowCost > maxBytes {
			if len(resultRows) == 0 {
				if row, ok := buildTruncatedRow(string(b), maxBytes-2); ok {
					resultRows = append(resultRows, row)
				}
			}
			truncated = true
			break
		}
		approxBytes += rowCost
		resultRows = append(resultRows, rowMap)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历结果失败: %s", crypto.RedactSecrets(err.Error(), pass, sec.ROPass, sec.RWPass))
	}

	return &MySQLQueryResult{
		Columns:     outputCols,
		Rows:        resultRows,
		RowCount:    len(resultRows),
		Truncated:   truncated,
		UsedAccount: user,
	}, nil
}

// GetMySQLSchema connects strictly as the policy's `agw_ro_*` account so even schema
// discovery is bounded by native MySQL GRANT privileges.
func GetMySQLSchema(ctx context.Context, c *crypto.Cipher, inst *db.MySQLInstance, pol *db.Policy, filterTable string, rules policy.MySQLRules) (*MySQLSchemaResult, error) {
	if !inst.Ready {
		return nil, errors.New("该 MySQL 实例尚未通过纳管检测")
	}
	sec, rawSec, err := DecryptPolicyMySQLSecret(c, pol)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(rawSec)
	if sec.ROUser == "" || sec.ROPass == "" {
		return nil, errors.New("该策略未授予只读/元数据查询权限，无法读取表结构")
	}

	rules, err = rules.BindDatabases(inst.DefaultDB)
	if err != nil {
		return nil, err
	}
	database := rules.AllowedDatabases[0]
	if strings.Contains(filterTable, ".") {
		d, t, e := policy.ParseMySQLTableName(filterTable)
		if e != nil || !slices.Contains(rules.AllowedDatabases, d) {
			return nil, errors.New("表名无效或数据库未授权")
		}
		database, filterTable = d, t
	}
	timeout := time.Duration(rules.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := sql.Open(mysqlDriverName, buildMySQLDSN(inst.Host, inst.Port, sec.ROUser, sec.ROPass, database, timeout))
	if err != nil {
		return nil, errors.New(crypto.RedactSecrets(err.Error(), sec.ROPass))
	}
	defer conn.Close()

	rows, err := conn.QueryContext(qctx, "SHOW TABLES")
	if err != nil {
		return nil, fmt.Errorf("查询表列表失败: %s", crypto.RedactSecrets(err.Error(), sec.ROPass))
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return nil, fmt.Errorf("扫描表名失败: %v", err)
		}
		if filterTable != "" && !strings.EqualFold(name, filterTable) {
			continue
		}
		if isTableHidden(database, name, rules.AllowedTables, rules.BlockedTables) {
			continue
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("遍历表列表失败: %s", crypto.RedactSecrets(err.Error(), sec.ROPass))
	}
	rows.Close()

	res := &MySQLSchemaResult{
		Database: database,
		Tables:   make(map[string][]TableColumnInfo, len(tables)),
	}
	for _, tbl := range tables {
		if !reSafeIdent.MatchString(tbl) {
			continue
		}
		cRows, err := conn.QueryContext(qctx, "SHOW COLUMNS FROM `"+tbl+"`")
		if err != nil {
			return nil, fmt.Errorf("查询表 %s 字段失败: %s", tbl, crypto.RedactSecrets(err.Error(), sec.ROPass))
		}
		var cols []TableColumnInfo
		for cRows.Next() {
			var field, colType, nullable, key string
			var def, extra sql.NullString
			if err := cRows.Scan(&field, &colType, &nullable, &key, &def, &extra); err != nil {
				cRows.Close()
				return nil, fmt.Errorf("扫描表 %s 字段失败: %s", tbl, crypto.RedactSecrets(err.Error(), sec.ROPass))
			}
			var d any
			if def.Valid {
				d = def.String
			}
			cols = append(cols, TableColumnInfo{Name: field, Type: colType, Null: nullable, Key: key, Default: d})
		}
		cErr := cRows.Err()
		cRows.Close()
		if cErr != nil {
			return nil, fmt.Errorf("遍历表 %s 字段失败: %s", tbl, crypto.RedactSecrets(cErr.Error(), sec.ROPass))
		}
		res.Tables[tbl] = cols
	}
	return res, nil
}

type compiledMask struct {
	re       *regexp.Regexp
	strategy string
}

func compileMaskRules(rules []policy.MaskRule) ([]compiledMask, error) {
	out := make([]compiledMask, 0, len(rules))
	for i, r := range rules {
		pat := strings.TrimSpace(r.Pattern)
		if pat == "" {
			continue
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("脱敏规则 #%d 正则 %q 无效: %w", i+1, pat, err)
		}
		out = append(out, compiledMask{re: re, strategy: r.Strategy})
	}
	return out, nil
}

func normalizeSQLValue(v any) any {
	switch tv := v.(type) {
	case nil:
		return nil
	case []byte:
		return string(tv)
	case time.Time:
		return tv.Format(time.RFC3339)
	default:
		return tv
	}
}

func dedupeColumnNames(cols []string) []string {
	reserved := make(map[string]bool, len(cols))
	for _, col := range cols {
		reserved[col] = true
	}
	used := make(map[string]bool, len(cols))
	out := make([]string, len(cols))
	for i, col := range cols {
		if !used[col] {
			out[i] = col
			used[col] = true
			continue
		}
		for n := 2; ; n++ {
			cand := fmt.Sprintf("%s_%d", col, n)
			if !used[cand] && !reserved[cand] {
				out[i] = cand
				used[cand] = true
				break
			}
		}
	}
	return out
}

func buildTruncatedRow(rawRowJSON string, maxBytes int) (map[string]any, bool) {
	wrapper := map[string]any{"_truncated_row": ""}
	baseBytes, _ := json.Marshal(wrapper)
	if maxBytes < len(baseBytes) {
		return nil, false
	}
	if maxBytes == len(baseBytes) {
		return wrapper, true
	}
	// Shrink preview until the FINAL marshaled JSON (including key & escaping overhead) fits maxBytes.
	runes := []rune(rawRowJSON)
	lo, hi := 0, len(runes)
	best := ""
	suffix := "...[TRUNCATED]"
	for lo <= hi {
		mid := (lo + hi) / 2
		cand := string(runes[:mid])
		if mid < len(runes) {
			cand += suffix
		}
		b, _ := json.Marshal(map[string]any{"_truncated_row": cand})
		if len(b) <= maxBytes {
			best = cand
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	wrapper["_truncated_row"] = best
	return wrapper, true
}

func matchTableEntry(defaultDB, tbl, entry string) bool {
	_, tl, err := policy.ParseMySQLTableName(tbl)
	if err != nil {
		tl = strings.Trim(strings.TrimSpace(tbl), "`")
	}
	elDB, elTbl, err := policy.ParseMySQLTableName(entry)
	if err != nil {
		return false
	}
	if elDB != "" && defaultDB != "" && elDB != defaultDB {
		return false
	}
	return strings.EqualFold(elTbl, tl)
}

func isTableHidden(defaultDB, tbl string, allowed, blocked []string) bool {
	for _, b := range blocked {
		if matchTableEntry(defaultDB, tbl, b) {
			return true
		}
	}
	if len(allowed) > 0 {
		for _, a := range allowed {
			if matchTableEntry(defaultDB, tbl, a) {
				return false
			}
		}
		return true
	}
	return false
}

var reSafeIdent = regexp.MustCompile(`^[a-zA-Z0-9_$-]+$`)
