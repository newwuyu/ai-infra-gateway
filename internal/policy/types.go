package policy

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"
)

var validMaskStrategies = map[string]bool{
	"":             true,
	"redact":       true,
	"hide":         true,
	"phone_mask":   true,
	"email_mask":   true,
	"id_card_mask": true,
	"hash":         true,
}

type Decision string

const (
	DecisionAllow           Decision = "allow"
	DecisionRequireApproval Decision = "require_approval"
	DecisionDeny            Decision = "deny"
)

const (
	PresetMySQLRO         = "mysql_ro"
	PresetMySQLRWApproval = "mysql_rw_approval"
	PresetMySQLCustom     = "mysql_custom"
	PresetSSHTemplate     = "ssh_template"
	PresetSSHRestricted   = "ssh_restricted"
)

// MaskRule describes how a MySQL result column matching Pattern should be masked.
type MaskRule struct {
	Pattern  string `json:"pattern"`
	Strategy string `json:"strategy"` // redact | phone_mask | email_mask | id_card_mask | hash
}

// PathRule defines per-directory Read / Write / Delete permissions enforced by
// both AST evaluation and Linux Landlock LSM inside gw-runner.
type PathRule struct {
	Path   string `json:"path"`
	Read   bool   `json:"read"`
	Write  bool   `json:"write"`
	Delete bool   `json:"delete"`
}

// MySQLRules defines AST guardrails and native MySQL GRANT scope for a policy.
// Native table/DML isolation is enforced in the MySQL engine via auto-provisioned
// least-privilege accounts (agw_ro_* / agw_rw_*).
type MySQLRules struct {
	DatabaseMode       string     `json:"database_mode,omitempty"`
	AllowedDatabases   []string   `json:"allowed_databases,omitempty"`
	AllowedStatements  []string   `json:"allowed_statements"`
	ApprovalStatements []string   `json:"approval_statements"`
	RequireWhereOnDML  bool       `json:"require_where_on_dml"`
	MaxLimit           int        `json:"max_limit"`
	BlockSystemSchemas bool       `json:"block_system_schemas"`
	TimeoutSeconds     int        `json:"timeout_seconds"`
	MaxResultBytes     int        `json:"max_result_bytes"`
	AllowedTables      []string   `json:"allowed_tables"`
	BlockedTables      []string   `json:"blocked_tables"`
	MaskColumns        []MaskRule `json:"mask_columns"`
}

// SSHTemplate defines a parameterized safe SSH command.
type SSHTemplate struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Description     string            `json:"description,omitempty"`
	Command         string            `json:"command"`
	Params          map[string]string `json:"params"`
	RequireApproval bool              `json:"require_approval"`
}

// SSHRules defines AST guardrails, Landlock directory ACLs, and safe templates.
// Landlock kernel isolation via gw-runner is mandatory on every SSH host.
type SSHRules struct {
	Mode             string        `json:"mode"` // template | restricted
	TimeoutSeconds   int           `json:"timeout_seconds"`
	MaxOutputBytes   int           `json:"max_output_bytes"`
	AllowedCommands  []string      `json:"allowed_commands"`
	ApprovalCommands []string      `json:"approval_commands"`
	DeniedCommands   []string      `json:"denied_commands"`
	WorkingDir       string        `json:"working_dir"`
	PathRules        []PathRule    `json:"path_rules"`
	BlockedPaths     []string      `json:"blocked_paths"`
	Templates        []SSHTemplate `json:"templates"`
}

// EvalResult is the output of evaluating a SQL query or SSH command against policy rules.
type EvalResult struct {
	Decision      Decision `json:"decision"`
	RuleHit       string   `json:"rule_hit"`
	Reason        string   `json:"reason"`
	StatementType string   `json:"statement_type,omitempty"`
	Rewritten     string   `json:"rewritten"`
	UseRW         bool     `json:"use_rw"`
	Tables        []string `json:"tables,omitempty"`
	Commands      []string `json:"commands,omitempty"`
}

func defaultMaskRules() []MaskRule {
	return []MaskRule{
		{Pattern: `(?i)(phone|mobile|tel)`, Strategy: "phone_mask"},
		{Pattern: `(?i)(password|passwd|pwd|secret|token|api_?key|access_?key)`, Strategy: "redact"},
		{Pattern: `(?i)(id_?card|ssn|passport)`, Strategy: "id_card_mask"},
		{Pattern: `(?i)email`, Strategy: "email_mask"},
	}
}

func defaultDeniedSSHCommands() []string {
	return []string{
		"rm", "rmdir", "unlink", "mkfs", "dd", "chmod", "chown", "chattr",
		"shutdown", "reboot", "halt", "poweroff", "init",
		"useradd", "userdel", "usermod", "passwd", "visudo",
		"curl", "wget", "nc", "ncat", "netcat", "socat", "telnet",
		"bash", "sh", "zsh", "dash", "ksh", "csh", "eval", "exec", "source",
		"sudo", "su", "doas",
		"python", "python2", "python3", "perl", "ruby", "node", "php",
		"crontab", "iptables", "nft", "mount", "umount", "kill", "killall", "pkill",
	}
}

func defaultBlockedPaths() []string {
	return []string{
		"/etc/shadow", "/etc/gshadow", "/etc/sudoers",
		"/root/.ssh", "/.ssh", "id_rsa", "id_ed25519",
		"*.pem", "*.key", "*.p12", ".env",
		"/proc/*/environ", "/proc/self/environ",
	}
}

func DefaultMySQLRORules() MySQLRules {
	return MySQLRules{
		AllowedStatements:  []string{"SELECT", "SHOW", "DESCRIBE", "EXPLAIN"},
		ApprovalStatements: []string{},
		RequireWhereOnDML:  true,
		MaxLimit:           100,
		BlockSystemSchemas: true,
		TimeoutSeconds:     10,
		MaxResultBytes:     65536,
		AllowedTables:      []string{},
		BlockedTables:      []string{},
		MaskColumns:        defaultMaskRules(),
	}
}

func DefaultMySQLRWApprovalRules() MySQLRules {
	return MySQLRules{
		AllowedStatements:  []string{"SELECT", "SHOW", "DESCRIBE", "EXPLAIN"},
		ApprovalStatements: []string{"INSERT", "UPDATE", "DELETE"},
		RequireWhereOnDML:  true,
		MaxLimit:           100,
		BlockSystemSchemas: true,
		TimeoutSeconds:     10,
		MaxResultBytes:     65536,
		AllowedTables:      []string{},
		BlockedTables:      []string{},
		MaskColumns:        defaultMaskRules(),
	}
}

var reSafeMySQLTableIdent = regexp.MustCompile(`^[a-zA-Z0-9_$-]+$`)

// ParseMySQLTableName parses and validates a bare (`orders`) or db-qualified
// (`demo.orders` or “ `demo`.`orders` “) MySQL table identifier.
func ParseMySQLTableName(raw string) (dbPart, tblPart string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", fmt.Errorf("表名不能为空")
	}
	stripSeg := func(seg string) string {
		return strings.Trim(strings.TrimSpace(seg), "`\"' ")
	}
	parts := strings.Split(s, ".")
	if len(parts) > 2 {
		return "", "", fmt.Errorf("非法的表名 %q（最多支持 db.table 两段格式）", raw)
	}
	if len(parts) == 2 {
		dbPart = stripSeg(parts[0])
		tblPart = stripSeg(parts[1])
		if dbPart == "" || !reSafeMySQLTableIdent.MatchString(dbPart) {
			return "", "", fmt.Errorf("非法的数据库名 %q（来源: %q）", dbPart, raw)
		}
	} else {
		tblPart = stripSeg(parts[0])
	}
	if tblPart == "" || !reSafeMySQLTableIdent.MatchString(tblPart) {
		return "", "", fmt.Errorf("非法的表名 %q", raw)
	}
	return dbPart, tblPart, nil
}

// ValidateMySQLTablesForDB verifies every allowed and blocked table entry parses
// cleanly and does not reference a database other than defaultDB.
func ValidateMySQLTablesForDB(defaultDB string, rules MySQLRules) error {
	checkList := func(label string, items []string) error {
		for _, entry := range items {
			if strings.TrimSpace(entry) == "" {
				continue
			}
			dbPart, _, err := ParseMySQLTableName(entry)
			if err != nil {
				return fmt.Errorf("%s包含%v", label, err)
			}
			if dbPart != "" && defaultDB != "" && !strings.EqualFold(dbPart, defaultDB) {
				return fmt.Errorf("%s条目 %q 不属于当前默认数据库 %q", label, entry, defaultDB)
			}
		}
		return nil
	}
	if err := checkList("允许表白名单", rules.AllowedTables); err != nil {
		return err
	}
	if err := checkList("禁止表黑名单", rules.BlockedTables); err != nil {
		return err
	}
	return nil
}

func normalizeMySQLTableList(label string, items []string) ([]string, error) {
	out := make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, entry := range items {
		if strings.TrimSpace(entry) == "" {
			continue
		}
		dbPart, tblPart, err := ParseMySQLTableName(entry)
		if err != nil {
			return nil, fmt.Errorf("%s包含%v", label, err)
		}
		canon := tblPart
		if dbPart != "" {
			canon = dbPart + "." + tblPart
		}
		key := dbPart + "." + strings.ToLower(tblPart)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, canon)
	}
	return out, nil
}

func DefaultSSHTemplateRules() SSHRules {
	return SSHRules{
		Mode:             "template",
		TimeoutSeconds:   30,
		MaxOutputBytes:   65536,
		AllowedCommands:  []string{},
		ApprovalCommands: []string{},
		DeniedCommands:   defaultDeniedSSHCommands(),
		WorkingDir:       "",
		PathRules: []PathRule{
			{Path: "/var/log", Read: true, Write: false, Delete: false},
		},
		BlockedPaths: defaultBlockedPaths(),
		Templates: []SSHTemplate{
			{
				ID:              "tail_syslog",
				Name:            "查看系统日志",
				Description:     "查看指定行数日志",
				Command:         "tail -n {{lines}} /var/log/{{file}}",
				Params:          map[string]string{"lines": `^[1-9][0-9]{0,2}$`, "file": `^(syslog|messages|nginx/access\.log|nginx/error\.log)$`},
				RequireApproval: false,
			},
			{
				ID:              "check_disk",
				Name:            "查看磁盘使用率",
				Description:     "执行 df -h",
				Command:         "df -h",
				Params:          map[string]string{},
				RequireApproval: false,
			},
		},
	}
}

func DefaultSSHRestrictedRules() SSHRules {
	return SSHRules{
		Mode:             "restricted",
		TimeoutSeconds:   30,
		MaxOutputBytes:   65536,
		AllowedCommands:  []string{"ls", "cat", "tail", "head", "grep", "ps", "df", "du", "free", "uptime", "whoami", "hostname", "uname", "stat", "wc", "sort", "uniq", "date", "ss", "netstat", "systemctl", "docker", "journalctl"},
		ApprovalCommands: []string{"systemctl restart", "systemctl reload", "systemctl stop", "docker restart", "docker stop"},
		DeniedCommands:   defaultDeniedSSHCommands(),
		WorkingDir:       "",
		PathRules:        []PathRule{},
		BlockedPaths:     defaultBlockedPaths(),
		Templates:        []SSHTemplate{},
	}
}

func DefaultRulesJSON(preset string) string {
	var v any
	switch preset {
	case PresetMySQLRO:
		v = DefaultMySQLRORules()
	case PresetMySQLRWApproval, PresetMySQLCustom:
		v = DefaultMySQLRWApprovalRules()
	case PresetSSHTemplate:
		v = DefaultSSHTemplateRules()
	case PresetSSHRestricted:
		v = DefaultSSHRestrictedRules()
	default:
		v = DefaultMySQLRORules()
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func upperUnique(items []string) []string {
	out := make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, s := range items {
		u := strings.ToUpper(strings.TrimSpace(s))
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	return out
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ValidatePathRules enforces Linux Landlock's additive inheritance semantics:
// a child directory rule CANNOT narrow permissions granted by any ancestor directory rule.
func ValidatePathRules(rules []PathRule) error {
	cleaned := make([]PathRule, 0, len(rules))
	for _, r := range rules {
		p := strings.TrimSpace(r.Path)
		if p == "" {
			return fmt.Errorf("目录规则路径不能为空")
		}
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("目录规则 %q 必须是 Linux 绝对路径（以 / 开头）", p)
		}
		if strings.ContainsAny(p, "\r\n\x00") {
			return fmt.Errorf("目录规则 %q 包含非法字符", p)
		}
		cr := r
		cr.Path = path.Clean(p)
		cleaned = append(cleaned, cr)
	}

	for i, child := range cleaned {
		for j, parent := range cleaned {
			if i == j {
				continue
			}
			isUnder := parent.Path == "/" && child.Path != "/" ||
				(parent.Path != "/" && strings.HasPrefix(child.Path, parent.Path+"/"))
			if !isUnder {
				continue
			}
			if (parent.Read && !child.Read) || (parent.Write && !child.Write) || (parent.Delete && !child.Delete) {
				return fmt.Errorf("目录规则冲突：Linux Landlock 采用父子权限叠加语义，子目录 %q 不能收窄父目录 %q 的权限，请改为平级目录配置", child.Path, parent.Path)
			}
		}
	}
	return nil
}

func ParseMySQLRules(raw string) (MySQLRules, error) {
	r := MySQLRules{
		RequireWhereOnDML:  true,
		MaxLimit:           100,
		BlockSystemSchemas: true,
		TimeoutSeconds:     10,
		MaxResultBytes:     65536,
	}
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return r, err
	}

	switch r.DatabaseMode {
	case "", DatabaseSelected, DatabaseCurrent, DatabaseDynamic:
	default:
		return r, fmt.Errorf("未知数据库授权模式 %q", r.DatabaseMode)
	}
	r.AllowedStatements = upperUnique(r.AllowedStatements)
	allowedSet := make(map[string]bool, len(r.AllowedStatements))
	for _, s := range r.AllowedStatements {
		allowedSet[s] = true
	}
	rawApproval := upperUnique(r.ApprovalStatements)
	r.ApprovalStatements = make([]string, 0, len(rawApproval))
	for _, s := range rawApproval {
		if !allowedSet[s] {
			r.ApprovalStatements = append(r.ApprovalStatements, s)
		}
	}

	if r.MaxLimit <= 0 {
		r.MaxLimit = 100
	}
	if r.TimeoutSeconds <= 0 {
		r.TimeoutSeconds = 10
	}
	if r.MaxResultBytes <= 0 {
		r.MaxResultBytes = 65536
	} else if r.MaxResultBytes < 64 {
		return r, fmt.Errorf("max_result_bytes 不能小于 64 字节（当前 %d）", r.MaxResultBytes)
	}
	var err error
	r.AllowedTables, err = normalizeMySQLTableList("允许表白名单", r.AllowedTables)
	if err != nil {
		return r, err
	}
	r.BlockedTables, err = normalizeMySQLTableList("禁止表黑名单", r.BlockedTables)
	if err != nil {
		return r, err
	}
	if r.MaskColumns == nil {
		r.MaskColumns = []MaskRule{}
	}
	for i, m := range r.MaskColumns {
		pat := strings.TrimSpace(m.Pattern)
		if pat == "" {
			return r, fmt.Errorf("脱敏规则 #%d 的正则 pattern 不能为空", i+1)
		}
		if _, err := regexp.Compile(pat); err != nil {
			return r, fmt.Errorf("脱敏规则 #%d 的正则 %q 无效: %v", i+1, pat, err)
		}
		strat := strings.ToLower(strings.TrimSpace(m.Strategy))
		if strat == "" {
			strat = "redact"
		}
		if !validMaskStrategies[strat] {
			return r, fmt.Errorf("脱敏规则 #%d 的策略 %q 无效", i+1, m.Strategy)
		}
		r.MaskColumns[i].Pattern = pat
		r.MaskColumns[i].Strategy = strat
	}
	return r, nil
}

func ParseSSHRules(raw string) (SSHRules, error) {
	var r SSHRules
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return r, err
	}
	if r.Mode == "" {
		r.Mode = "restricted"
	}
	if r.TimeoutSeconds <= 0 {
		r.TimeoutSeconds = 30
	}
	if r.MaxOutputBytes <= 0 {
		r.MaxOutputBytes = 65536
	}
	cleanSingleCommands := func(label string, items []string) ([]string, error) {
		out := make([]string, 0, len(items))
		seen := make(map[string]bool, len(items))
		for _, raw := range items {
			s := strings.TrimSpace(raw)
			if s == "" {
				continue
			}
			if strings.ContainsAny(s, " \t\r\n") {
				return nil, fmt.Errorf("%s中的 %q 包含空白字符：基础命令白/黑名单仅接受单个命令名（多词规则请配置到「需人工审批命令」）", label, s)
			}
			key := strings.ToLower(s)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, s)
		}
		return out, nil
	}
	var err error
	r.AllowedCommands, err = cleanSingleCommands("允许命令白名单", r.AllowedCommands)
	if err != nil {
		return r, err
	}
	r.ApprovalCommands = nonNilStrings(r.ApprovalCommands)
	r.DeniedCommands, err = cleanSingleCommands("禁用命令黑名单", r.DeniedCommands)
	if err != nil {
		return r, err
	}
	r.BlockedPaths = nonNilStrings(r.BlockedPaths)
	if r.PathRules == nil {
		r.PathRules = []PathRule{}
	}
	for i := range r.PathRules {
		r.PathRules[i].Path = path.Clean(strings.TrimSpace(r.PathRules[i].Path))
	}
	if err := ValidatePathRules(r.PathRules); err != nil {
		return r, err
	}
	if r.Templates == nil {
		r.Templates = []SSHTemplate{}
	}
	seenTplIDs := make(map[string]bool, len(r.Templates))
	for i := range r.Templates {
		tpl := &r.Templates[i]
		tpl.ID = strings.TrimSpace(tpl.ID)
		tpl.Command = strings.TrimSpace(tpl.Command)
		if tpl.ID == "" {
			return r, fmt.Errorf("命令模板 #%d 的 ID 不能为空", i+1)
		}
		idKey := strings.ToLower(tpl.ID)
		if seenTplIDs[idKey] {
			return r, fmt.Errorf("命令模板 ID %q 重复，请确保每个模板 ID 唯一", tpl.ID)
		}
		seenTplIDs[idKey] = true
		if tpl.Command == "" {
			return r, fmt.Errorf("模板 %q 的命令不能为空", tpl.ID)
		}
		if tpl.Params == nil {
			tpl.Params = map[string]string{}
		}
		for k, pat := range tpl.Params {
			trimmed := strings.TrimSpace(pat)
			if trimmed == "" {
				return r, fmt.Errorf("模板 %q 的参数 %q 正则不能为空", tpl.ID, k)
			}
			if _, err := regexp.Compile(trimmed); err != nil {
				return r, fmt.Errorf("模板 %q 的参数 %q 正则 %q 无效: %v", tpl.ID, k, pat, err)
			}
		}
	}
	return r, nil
}

func NormalizePolicyRulesJSON(targetType, raw string) (string, error) {
	if targetType == "mysql" {
		r, err := ParseMySQLRules(raw)
		if err != nil {
			return "", err
		}
		b, err := json.Marshal(r)
		return string(b), err
	}
	r, err := ParseSSHRules(raw)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(r)
	return string(b), err
}
