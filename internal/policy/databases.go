package policy

import (
	"fmt"
	"slices"
	"strings"
)

const (
	DatabaseSelected = "selected"
	DatabaseCurrent  = "current"
	DatabaseDynamic  = "dynamic"
)

// ExpandDatabases snapshots only visible databases inside the instance scope.
// Retain the current default across refreshes, even when discovery order changes.
func (r MySQLRules) ExpandDatabases(scope string, visible, previous []string) (MySQLRules, error) {
	options, err := InstanceDatabases(scope)
	if err != nil {
		return r, err
	}
	if r.DatabaseMode != DatabaseDynamic && r.DatabaseMode != DatabaseCurrent {
		return r, fmt.Errorf("该模式不支持自动选库")
	}
	available := make(map[string]bool)
	for _, name := range visible {
		if len(name) > 64 || !reSafeMySQLTableIdent.MatchString(name) || (r.BlockSystemSchemas && systemSchemas[strings.ToLower(name)]) {
			continue
		}
		if len(options) != 0 && !slices.Contains(options, name) {
			continue
		}
		// A qualified-only allowlist gives no access to unrelated new schemas.
		if r.DatabaseMode == DatabaseDynamic && len(r.AllowedTables) > 0 && len(r.ForDatabase(name).AllowedTables) == 0 {
			continue
		}
		available[name] = true
	}
	order := options
	if len(order) == 0 {
		order = slices.Clone(visible)
		slices.Sort(order)
	}
	r.AllowedDatabases = nil
	for _, list := range [][]string{previous, order} {
		for _, name := range list {
			if available[name] {
				r.AllowedDatabases = append(r.AllowedDatabases, name)
				delete(available, name)
			}
		}
	}
	_, err = r.Databases(scope, false)
	return r, err
}

// Instance scopes retain the legacy default_db column. Empty means unrestricted selection.
func InstanceDatabases(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	names := strings.Split(raw, ",")
	for i, n := range names {
		names[i] = strings.TrimSpace(n)
	}
	return names, validateNames(names)
}

func validateNames(names []string) error {
	for i, n := range names {
		if len(n) > 64 || !reSafeMySQLTableIdent.MatchString(n) || slices.Contains(names[:i], n) {
			return fmt.Errorf("数据库名无效或重复：%q", n)
		}
	}
	return nil
}

// Only stored legacy policies on single-database instances may infer a database.
func (r MySQLRules) Databases(scope string, legacy bool) ([]string, error) {
	options, err := InstanceDatabases(scope)
	if err != nil {
		return nil, err
	}
	names := r.AllowedDatabases
	inferSingle := legacy && r.DatabaseMode == "" && names == nil && len(options) == 1
	if inferSingle {
		names = options
	}
	if len(names) == 0 && r.DatabaseMode != DatabaseDynamic {
		return nil, fmt.Errorf("请至少选择一个授权数据库")
	}
	if err := validateNames(names); err != nil {
		return nil, err
	}
	for _, n := range names {
		if len(options) > 0 && !slices.Contains(options, n) {
			return nil, fmt.Errorf("数据库 %q 超出实例范围", n)
		}
		if r.BlockSystemSchemas && systemSchemas[strings.ToLower(n)] {
			return nil, fmt.Errorf("禁止授权系统库 %q", n)
		}
	}
	for _, list := range [][]string{r.AllowedTables, r.BlockedTables} {
		for _, t := range list {
			db, _, err := ParseMySQLTableName(t)
			if err != nil {
				return nil, err
			}
			// Retain qualified rules for a disappeared database without granting it.
			if r.DatabaseMode == DatabaseDynamic && db != "" && (len(options) == 0 || slices.Contains(options, db)) && !(r.BlockSystemSchemas && systemSchemas[strings.ToLower(db)]) {
				continue
			}
			if db != "" && !slices.Contains(names, db) && !(inferSingle && strings.EqualFold(db, names[0])) {
				return nil, fmt.Errorf("表 %q 不属于授权数据库", t)
			}
		}
	}
	return names, nil
}

// Bare table rules apply to each database. An empty filtered allowlist must
// never turn into a database-wide grant.
func (r MySQLRules) ForDatabase(name string) MySQLRules {
	filter := func(list []string) []string {
		var out []string
		for _, t := range list {
			d, table, err := ParseMySQLTableName(t)
			if err == nil && (d == "" || d == name || (r.DatabaseMode == "" && r.AllowedDatabases == nil && strings.EqualFold(d, name))) {
				out = append(out, table)
			}
		}
		return out
	}
	r.AllowedTables = filter(r.AllowedTables)
	r.BlockedTables = filter(r.BlockedTables)
	return r
}

// BindDatabases resolves stored single-database rules before switching to exact
// database matching. Validate first so a foreign qualifier cannot be discarded.
func (r MySQLRules) BindDatabases(scope string) (MySQLRules, error) {
	names, err := r.Databases(scope, true)
	if err != nil {
		return MySQLRules{}, err
	}
	if len(names) == 0 {
		return MySQLRules{}, fmt.Errorf("当前没有可访问的数据库")
	}
	if r.AllowedDatabases == nil {
		r = r.ForDatabase(names[0])
	}
	r.AllowedDatabases = names
	return r, nil
}
