package policy

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/xwb1989/sqlparser"
)

var dangerousSQLFuncs = map[string]bool{
	"load_file":    true,
	"sleep":        true,
	"benchmark":    true,
	"sys_exec":     true,
	"sys_eval":     true,
	"sys_get":      true,
	"sys_set":      true,
	"get_lock":     true,
	"release_lock": true,
}

var systemSchemas = map[string]bool{
	"mysql":              true,
	"information_schema": true,
	"performance_schema": true,
	"sys":                true,
}

const showTablePrefix = `(?is)^show\s+(?:full\s+)?(?:create\s+table|(?:columns|fields|index|keys|indexes)\s+(?:from|in))\s+`

var (
	reLeadingComment  = regexp.MustCompile(`^(?:\s+|/\*.*?\*/|--[^\n]*\n|#[^\n]*\n)*`)
	reExplainPrefix   = regexp.MustCompile(`(?is)^(explain\s+(?:extended\s+|analyze\s+|format\s*=\s*(?:json|traditional|tree)\s+)?)(.+)$`)
	reDescPrefix      = regexp.MustCompile(`(?is)^(?:describe|desc)\s+([a-zA-Z0-9_.\x60]+)\s*;?\s*$`)
	reShowTablePrefix = regexp.MustCompile(showTablePrefix)
	reShowTableRef    = regexp.MustCompile(showTablePrefix + `([a-zA-Z0-9_$.\x60-]+)(?:\s+(?:from|in)\s+([a-zA-Z0-9_$\x60-]+))?(?:\s+(?:like|where)\s+.+)?\s*$`)
	reShowFromDB      = regexp.MustCompile(`(?is)^show\s+(?:(?:full\s+)?tables|table\s+status)\s+(?:from|in)\s+([a-zA-Z0-9_$\x60-]+)(?:\s|$)`)
	reIntoOutfile     = regexp.MustCompile(`(?is)\binto\s+(outfile|dumpfile)\b`)
)

func checkTableAccess(qual string, rules MySQLRules) (string, string) {
	cleaned := cleanTableName(qual)
	if cleaned == "" {
		return "", ""
	}
	if rules.BlockSystemSchemas && strings.Contains(cleaned, ".") {
		schema := strings.ToLower(strings.SplitN(cleaned, ".", 2)[0])
		if systemSchemas[schema] {
			return "mysql.system_schema_blocked", fmt.Sprintf("禁止访问系统库 %q", cleaned)
		}
	}
	if len(rules.AllowedDatabases) > 0 {
		db, _ := parseTableLoose(cleaned)
		if db == "" {
			cleaned = rules.AllowedDatabases[0] + "." + cleaned
		} else if !slices.Contains(rules.AllowedDatabases, db) {
			return "mysql.database_not_allowed", fmt.Sprintf("未授权数据库 %q", db)
		}
	}
	if isBlockedTable(cleaned, rules.BlockedTables) {
		return "mysql.blocked_table", fmt.Sprintf("访问了禁查表 %q", cleaned)
	}
	if len(rules.AllowedTables) > 0 && !isAllowedTable(cleaned, rules.AllowedTables) {
		return "mysql.table_not_allowed", fmt.Sprintf("表 %q 不在允许访问的白名单中", cleaned)
	}
	return "", ""
}

// EvaluateMySQL parses sql using AST and evaluates it against rules.
func EvaluateMySQL(rawSQL string, rules MySQLRules) EvalResult {
	if rules.DatabaseMode != "" && len(rules.AllowedDatabases) == 0 {
		return EvalResult{Decision: DecisionDeny, RuleHit: "mysql.database_not_allowed", Reason: "当前没有可访问的数据库"}
	}
	sqlStr := strings.TrimSpace(rawSQL)
	if sqlStr == "" {
		return EvalResult{
			Decision: DecisionDeny,
			RuleHit:  "mysql.empty_sql",
			Reason:   "SQL 语句不能为空",
		}
	}

	// Reject multi-statement queries early.
	pieces, err := sqlparser.SplitStatementToPieces(sqlStr)
	if err != nil {
		return EvalResult{
			Decision: DecisionDeny,
			RuleHit:  "mysql.split_error",
			Reason:   fmt.Sprintf("SQL 语法拆分失败: %v", err),
		}
	}
	nonEmpty := 0
	for _, p := range pieces {
		if strings.TrimSpace(p) != "" {
			nonEmpty++
		}
	}
	if nonEmpty > 1 {
		return EvalResult{
			Decision: DecisionDeny,
			RuleHit:  "mysql.multi_statement",
			Reason:   "禁止多语句执行（检测到多个 SQL 语句）",
		}
	}
	if len(pieces) > 0 {
		sqlStr = strings.TrimSpace(pieces[0])
	}
	sqlStr = strings.TrimRight(sqlStr, "; \t\r\n")

	// Guard against INTO OUTFILE / INTO DUMPFILE even if parser behaves leniently.
	if reIntoOutfile.MatchString(sqlStr) {
		return EvalResult{
			Decision: DecisionDeny,
			RuleHit:  "mysql.into_outfile",
			Reason:   "禁止使用 INTO OUTFILE / INTO DUMPFILE 导出文件",
		}
	}

	// Strip leading comments to accurately detect EXPLAIN / DESCRIBE.
	stripped := strings.TrimSpace(reLeadingComment.ReplaceAllString(sqlStr, ""))
	if stripped == "" {
		return EvalResult{
			Decision: DecisionDeny,
			RuleHit:  "mysql.empty_sql",
			Reason:   "SQL 语句不能为空",
		}
	}

	// Handle DESCRIBE / DESC <table>
	if m := reDescPrefix.FindStringSubmatch(stripped); len(m) == 2 {
		tbl := cleanTableName(m[1])
		if hit, reason := checkTableAccess(tbl, rules); hit != "" {
			return EvalResult{
				Decision:      DecisionDeny,
				RuleHit:       hit,
				Reason:        reason,
				StatementType: "DESCRIBE",
				Tables:        []string{tbl},
			}
		}
		return finalizeMySQLDecision("DESCRIBE", stripped, []string{tbl}, false, rules)
	}

	// Enforce table/schema checks on SHOW CREATE TABLE / SHOW COLUMNS / SHOW INDEX / SHOW ... FROM <db>.
	if reShowTablePrefix.MatchString(stripped) {
		m := reShowTableRef.FindStringSubmatch(stripped)
		if m == nil {
			return EvalResult{Decision: DecisionDeny, RuleHit: "mysql.invalid_table", Reason: "无法确定 SHOW 的目标表", StatementType: "SHOW"}
		}
		db, tbl, err := ParseMySQLTableName(m[1])
		if err != nil || (db != "" && m[2] != "") {
			return EvalResult{Decision: DecisionDeny, RuleHit: "mysql.invalid_table", Reason: "SHOW 表名无效或重复指定数据库", StatementType: "SHOW"}
		}
		if m[2] != "" {
			db = cleanTableName(m[2])
		}
		if db != "" {
			tbl = db + "." + tbl
		}
		if hit, reason := checkTableAccess(tbl, rules); hit != "" {
			return EvalResult{
				Decision:      DecisionDeny,
				RuleHit:       hit,
				Reason:        reason,
				StatementType: "SHOW",
				Tables:        []string{tbl},
			}
		}
		return finalizeMySQLDecision("SHOW", stripped, []string{tbl}, false, rules)
	}
	if m := reShowFromDB.FindStringSubmatch(stripped); len(m) == 2 {
		dbName := cleanTableName(m[1])
		if len(rules.AllowedDatabases) > 0 && !slices.Contains(rules.AllowedDatabases, dbName) {
			return EvalResult{Decision: DecisionDeny, RuleHit: "mysql.database_not_allowed", Reason: "未授权数据库 " + dbName, StatementType: "SHOW"}
		}
		if rules.BlockSystemSchemas && systemSchemas[strings.ToLower(dbName)] {
			return EvalResult{
				Decision:      DecisionDeny,
				RuleHit:       "mysql.system_schema_blocked",
				Reason:        fmt.Sprintf("禁止查看系统库 %q 元数据", dbName),
				StatementType: "SHOW",
			}
		}
	}

	// Handle EXPLAIN <inner select>
	isExplain := false
	explainPrefix := ""
	parseTarget := stripped
	if m := reExplainPrefix.FindStringSubmatch(stripped); len(m) == 3 {
		isExplain = true
		explainPrefix = strings.TrimSpace(m[1])
		parseTarget = strings.TrimSpace(m[2])
	}

	stmt, err := sqlparser.Parse(parseTarget)
	if err != nil {
		// Allow simple SHOW metadata statements if sqlparser struggles with MySQL-specific SHOW syntax.
		upper := strings.ToUpper(stripped)
		if !isExplain && isSafeSimpleShow(upper) {
			return finalizeMySQLDecision("SHOW", stripped, nil, false, rules)
		}
		return EvalResult{
			Decision: DecisionDeny,
			RuleHit:  "mysql.parse_error",
			Reason:   fmt.Sprintf("SQL AST 解析失败（拒绝放行）: %v", err),
		}
	}

	stmtType := classifyMySQLStmt(stmt)
	if isExplain {
		if stmtType != "SELECT" {
			return EvalResult{
				Decision:      DecisionDeny,
				RuleHit:       "mysql.explain_non_select",
				Reason:        fmt.Sprintf("EXPLAIN 仅允许用于 SELECT 语句，当前为 %s", stmtType),
				StatementType: "EXPLAIN",
			}
		}
		stmtType = "EXPLAIN"
	}

	// Walk AST to collect tables, check dangerous functions, and check SELECT ... INTO.
	tablesMap := map[string]struct{}{}
	var deniedHit, deniedReason string
	_ = sqlparser.Walk(func(node sqlparser.SQLNode) (bool, error) {
		switch n := node.(type) {
		case *sqlparser.ColName, *sqlparser.StarExpr:
			// Column qualifiers are table aliases, not additional table references.
			return false, nil
		case sqlparser.TableName:
			name := strings.TrimSpace(n.Name.String())
			if name != "" {
				qual := name
				if !n.Qualifier.IsEmpty() {
					qual = n.Qualifier.String() + "." + name
				}
				tablesMap[qual] = struct{}{}
				if hit, reason := checkTableAccess(qual, rules); hit != "" {
					deniedHit = hit
					deniedReason = reason
					return false, nil
				}
			}
		case *sqlparser.FuncExpr:
			fn := strings.ToLower(n.Name.String())
			if dangerousSQLFuncs[fn] {
				deniedHit = "mysql.dangerous_function"
				deniedReason = fmt.Sprintf("禁止调用危险函数 %s()", fn)
				return false, nil
			}
		}
		return true, nil
	}, stmt)

	tables := make([]string, 0, len(tablesMap))
	for t := range tablesMap {
		tables = append(tables, t)
	}

	if deniedHit != "" {
		return EvalResult{
			Decision:      DecisionDeny,
			RuleHit:       deniedHit,
			Reason:        deniedReason,
			StatementType: stmtType,
			Tables:        tables,
		}
	}

	// Enforce WHERE clause on UPDATE / DELETE and reject trivial tautologies.
	switch s := stmt.(type) {
	case *sqlparser.Update:
		if rules.RequireWhereOnDML {
			if s.Where == nil {
				return EvalResult{
					Decision:      DecisionDeny,
					RuleHit:       "mysql.dml_missing_where",
					Reason:        "UPDATE 语句必须包含 WHERE 条件",
					StatementType: stmtType,
					Tables:        tables,
				}
			}
			if isTautology(s.Where.Expr) {
				return EvalResult{
					Decision:      DecisionDeny,
					RuleHit:       "mysql.dml_tautology_where",
					Reason:        fmt.Sprintf("UPDATE WHERE 条件疑似恒真 (%s)，已拦截", sqlparser.String(s.Where.Expr)),
					StatementType: stmtType,
					Tables:        tables,
				}
			}
		}
	case *sqlparser.Delete:
		if rules.RequireWhereOnDML {
			if s.Where == nil {
				return EvalResult{
					Decision:      DecisionDeny,
					RuleHit:       "mysql.dml_missing_where",
					Reason:        "DELETE 语句必须包含 WHERE 条件",
					StatementType: stmtType,
					Tables:        tables,
				}
			}
			if isTautology(s.Where.Expr) {
				return EvalResult{
					Decision:      DecisionDeny,
					RuleHit:       "mysql.dml_tautology_where",
					Reason:        fmt.Sprintf("DELETE WHERE 条件疑似恒真 (%s)，已拦截", sqlparser.String(s.Where.Expr)),
					StatementType: stmtType,
					Tables:        tables,
				}
			}
		}
	}

	// Auto-rewrite LIMIT on SELECT / UNION queries.
	rewritten := stripped
	limitModified := false
	if rules.MaxLimit > 0 && !isExplain {
		limitModified = enforceLimit(stmt, int64(rules.MaxLimit))
		if limitModified || stmtType == "SELECT" {
			rewritten = sqlparser.String(stmt)
		}
	} else if isExplain {
		rewritten = explainPrefix + " " + sqlparser.String(stmt)
	}

	useRW := stmtType == "INSERT" || stmtType == "UPDATE" || stmtType == "DELETE" || stmtType == "DDL"
	res := finalizeMySQLDecision(stmtType, rewritten, tables, useRW, rules)
	if limitModified && res.Decision == DecisionAllow {
		res.RuleHit = res.RuleHit + "+auto_limit"
		res.Reason = fmt.Sprintf("%s（已自动限制 LIMIT %d）", res.Reason, rules.MaxLimit)
	}
	return res
}

func finalizeMySQLDecision(stmtType, rewritten string, tables []string, useRW bool, rules MySQLRules) EvalResult {
	if containsFold(rules.AllowedStatements, stmtType) {
		return EvalResult{
			Decision:      DecisionAllow,
			RuleHit:       "mysql.allowed_statement:" + stmtType,
			Reason:        fmt.Sprintf("允许执行 %s 语句", stmtType),
			StatementType: stmtType,
			Rewritten:     rewritten,
			UseRW:         useRW,
			Tables:        tables,
		}
	}
	if containsFold(rules.ApprovalStatements, stmtType) {
		return EvalResult{
			Decision:      DecisionRequireApproval,
			RuleHit:       "mysql.approval_statement:" + stmtType,
			Reason:        fmt.Sprintf("%s 语句需要人工审批后执行", stmtType),
			StatementType: stmtType,
			Rewritten:     rewritten,
			UseRW:         useRW,
			Tables:        tables,
		}
	}
	return EvalResult{
		Decision:      DecisionDeny,
		RuleHit:       "mysql.denied_statement:" + stmtType,
		Reason:        fmt.Sprintf("策略不允许执行 %s 语句", stmtType),
		StatementType: stmtType,
		Rewritten:     "",
		UseRW:         useRW,
		Tables:        tables,
	}
}

func classifyMySQLStmt(stmt sqlparser.Statement) string {
	switch stmt.(type) {
	case *sqlparser.Select, *sqlparser.Union, *sqlparser.ParenSelect:
		return "SELECT"
	case *sqlparser.Show:
		return "SHOW"
	case *sqlparser.OtherRead:
		return "DESCRIBE"
	case *sqlparser.Insert:
		return "INSERT"
	case *sqlparser.Update:
		return "UPDATE"
	case *sqlparser.Delete:
		return "DELETE"
	case *sqlparser.DDL:
		return "DDL"
	case *sqlparser.Set, *sqlparser.Use, *sqlparser.OtherAdmin, *sqlparser.DBDDL, *sqlparser.Begin, *sqlparser.Commit, *sqlparser.Rollback:
		return "OTHER"
	default:
		return "OTHER"
	}
}

func isSafeSimpleShow(upper string) bool {
	allowedPrefixes := []string{
		"SHOW TABLES", "SHOW FULL TABLES", "SHOW DATABASES",
		"SHOW SCHEMAS", "SHOW TABLE STATUS",
	}
	for _, p := range allowedPrefixes {
		if strings.HasPrefix(upper, p) {
			return !strings.Contains(upper, ";")
		}
	}
	return false
}

func enforceLimit(stmt sqlparser.Statement, maxLimit int64) bool {
	switch s := stmt.(type) {
	case *sqlparser.Select:
		return clampLimit(&s.Limit, maxLimit)
	case *sqlparser.Union:
		return clampLimit(&s.Limit, maxLimit)
	case *sqlparser.ParenSelect:
		return enforceLimit(s.Select, maxLimit)
	}
	return false
}

func clampLimit(limitPtr **sqlparser.Limit, maxLimit int64) bool {
	if *limitPtr == nil {
		*limitPtr = &sqlparser.Limit{
			Rowcount: sqlparser.NewIntVal([]byte(strconv.FormatInt(maxLimit, 10))),
		}
		return true
	}
	rc := (*limitPtr).Rowcount
	if rc == nil {
		(*limitPtr).Rowcount = sqlparser.NewIntVal([]byte(strconv.FormatInt(maxLimit, 10)))
		return true
	}
	if val, ok := rc.(*sqlparser.SQLVal); ok && val.Type == sqlparser.IntVal {
		n, err := strconv.ParseInt(string(val.Val), 10, 64)
		if err == nil && n > maxLimit {
			(*limitPtr).Rowcount = sqlparser.NewIntVal([]byte(strconv.FormatInt(maxLimit, 10)))
			return true
		}
		return false
	}
	// Non-literal LIMIT (e.g. expression) gets clamped safely.
	(*limitPtr).Rowcount = sqlparser.NewIntVal([]byte(strconv.FormatInt(maxLimit, 10)))
	return true
}

func isTautology(expr sqlparser.Expr) bool {
	switch e := expr.(type) {
	case *sqlparser.ParenExpr:
		return isTautology(e.Expr)
	case sqlparser.BoolVal:
		return bool(e)
	case *sqlparser.SQLVal:
		if e.Type == sqlparser.IntVal {
			n, err := strconv.ParseInt(string(e.Val), 10, 64)
			return err == nil && n != 0
		}
		return false
	case *sqlparser.ComparisonExpr:
		if e.Operator == sqlparser.EqualStr {
			l := strings.TrimSpace(sqlparser.String(e.Left))
			r := strings.TrimSpace(sqlparser.String(e.Right))
			if l != "" && strings.EqualFold(l, r) {
				return true
			}
		}
		if e.Operator == sqlparser.NotEqualStr {
			lv, lok := e.Left.(*sqlparser.SQLVal)
			rv, rok := e.Right.(*sqlparser.SQLVal)
			if lok && rok && string(lv.Val) != string(rv.Val) {
				return true
			}
		}
	case *sqlparser.OrExpr:
		return isTautology(e.Left) || isTautology(e.Right)
	}
	return false
}

func cleanTableName(s string) string {
	return strings.Trim(strings.TrimSpace(s), "`\"' ")
}

func parseTableLoose(raw string) (dbPart, tblPart string) {
	if db, tbl, err := ParseMySQLTableName(raw); err == nil {
		return db, strings.ToLower(tbl)
	}
	s := strings.TrimSpace(raw)
	if idx := strings.LastIndex(s, "."); idx >= 0 {
		return cleanTableName(s[:idx]), strings.ToLower(cleanTableName(s[idx+1:]))
	}
	return "", strings.ToLower(cleanTableName(s))
}

func isBlockedTable(table string, blocked []string) bool {
	if table == "" || len(blocked) == 0 {
		return false
	}
	tDB, tBase := parseTableLoose(table)
	if tBase == "" {
		return false
	}
	for _, b := range blocked {
		bDB, bBase := parseTableLoose(b)
		if bBase == "" {
			continue
		}
		if tDB != "" && bDB != "" {
			if tDB == bDB && tBase == bBase {
				return true
			}
			continue
		}
		if tBase == bBase {
			return true
		}
	}
	return false
}

func isAllowedTable(table string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	return isBlockedTable(table, allowed)
}

func containsFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(target)) {
			return true
		}
	}
	return false
}
