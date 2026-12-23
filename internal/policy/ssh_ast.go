package policy

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

type pathOp int

const (
	opRead pathOp = iota
	opWrite
	opDelete
)

// EvaluateSSHTemplate validates template_id + params, renders the command, and enforces
// the exact same Shell AST, denylist, Landlock-aligned directory ACL, and approval rules.
func EvaluateSSHTemplate(templateID string, params map[string]string, rules SSHRules) EvalResult {
	var tpl *SSHTemplate
	for i := range rules.Templates {
		if rules.Templates[i].ID == templateID {
			tpl = &rules.Templates[i]
			break
		}
	}
	if tpl == nil {
		return EvalResult{Decision: DecisionDeny, RuleHit: "ssh.template_not_found", Reason: fmt.Sprintf("未找到命令模板 %q", templateID)}
	}
	for k := range params {
		if _, ok := tpl.Params[k]; !ok {
			return EvalResult{Decision: DecisionDeny, RuleHit: "ssh.template_unknown_param", Reason: fmt.Sprintf("模板 %q 不接受参数 %q", templateID, k)}
		}
	}
	rendered := tpl.Command
	for name, pattern := range tpl.Params {
		val, ok := params[name]
		if !ok {
			return EvalResult{Decision: DecisionDeny, RuleHit: "ssh.template_missing_param", Reason: fmt.Sprintf("缺少必填参数 %q", name)}
		}
		if strings.ContainsAny(val, "\r\n\x00") {
			return EvalResult{Decision: DecisionDeny, RuleHit: "ssh.template_invalid_param", Reason: fmt.Sprintf("参数 %q 包含非法换行或空字符", name)}
		}
		anchored := pattern
		if !strings.HasPrefix(anchored, "^") {
			anchored = "^(?:" + anchored + ")$"
		}
		re, err := regexp.Compile(anchored)
		if err != nil {
			return EvalResult{Decision: DecisionDeny, RuleHit: "ssh.template_bad_regex", Reason: fmt.Sprintf("模板参数 %q 的正则配置有误: %v", name, err)}
		}
		if !re.MatchString(val) {
			return EvalResult{Decision: DecisionDeny, RuleHit: "ssh.template_invalid_param", Reason: fmt.Sprintf("参数 %q 值 %q 不符合正则 %s", name, val, pattern)}
		}
		rendered = strings.ReplaceAll(rendered, "{{"+name+"}}", val)
	}
	if strings.Contains(rendered, "{{") || strings.Contains(rendered, "}}") {
		return EvalResult{Decision: DecisionDeny, RuleHit: "ssh.template_unresolved_placeholder", Reason: "模板存在未替换的占位符"}
	}

	astRes := evaluateSSHAST(rendered, rules, true)
	if astRes.Decision == DecisionDeny {
		return astRes
	}
	if tpl.RequireApproval || astRes.Decision == DecisionRequireApproval {
		ruleHit := "ssh.template_approval:" + tpl.ID
		reason := fmt.Sprintf("模板 %q（%s）需要人工审批后执行", tpl.Name, tpl.ID)
		if !tpl.RequireApproval && astRes.Decision == DecisionRequireApproval {
			ruleHit, reason = astRes.RuleHit, astRes.Reason
		}
		return EvalResult{Decision: DecisionRequireApproval, RuleHit: ruleHit, Reason: reason, Rewritten: rendered, Commands: astRes.Commands}
	}
	return EvalResult{Decision: DecisionAllow, RuleHit: "ssh.template_allow:" + tpl.ID, Reason: fmt.Sprintf("允许执行安全模板 %q（%s）", tpl.Name, tpl.ID), Rewritten: rendered, Commands: astRes.Commands}
}

// EvaluateSSHCommand parses a shell command using mvdan.cc/sh/v3 AST and evaluates against rules.
func EvaluateSSHCommand(rawCmd string, rules SSHRules) EvalResult {
	cmd := strings.TrimSpace(rawCmd)
	if cmd == "" {
		return EvalResult{Decision: DecisionDeny, RuleHit: "ssh.empty_command", Reason: "命令不能为空"}
	}
	if strings.EqualFold(rules.Mode, "template") {
		return EvalResult{Decision: DecisionDeny, RuleHit: "ssh.template_mode_only", Reason: "当前策略仅允许使用预定义安全命令模板（template_id），禁止自由命令"}
	}
	return evaluateSSHAST(cmd, rules, false)
}

func evaluateSSHAST(rawCmd string, rules SSHRules, fromTemplate bool) EvalResult {
	cmd := strings.TrimSpace(rawCmd)
	if cmd == "" {
		return EvalResult{Decision: DecisionDeny, RuleHit: "ssh.empty_command", Reason: "命令不能为空"}
	}
	if strings.ContainsAny(cmd, "\x00") {
		return EvalResult{Decision: DecisionDeny, RuleHit: "ssh.null_byte", Reason: "命令包含非法空字符"}
	}

	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(cmd), "")
	if err != nil {
		return EvalResult{Decision: DecisionDeny, RuleHit: "ssh.parse_error", Reason: fmt.Sprintf("Shell AST 解析失败（拒绝放行）: %v", err)}
	}
	if len(file.Stmts) == 0 {
		return EvalResult{Decision: DecisionDeny, RuleHit: "ssh.empty_command", Reason: "命令不能为空"}
	}

	var deniedHit, deniedReason string
	needApproval := false
	approvalHit, approvalReason := "", ""
	var cmds []string
	deny := func(hit, reason string) bool {
		deniedHit, deniedReason = hit, reason
		return false
	}

	syntax.Walk(file, func(node syntax.Node) bool {
		if deniedHit != "" {
			return false
		}
		switch n := node.(type) {
		case *syntax.CmdSubst:
			return deny("ssh.cmd_subst", "禁止命令替换 $(...) 或反引号")
		case *syntax.ProcSubst:
			return deny("ssh.proc_subst", "禁止进程替换 <(...) / >(...)")
		case *syntax.ParamExp:
			return deny("ssh.param_exp_denied", "禁止环境变量或参数展开 ($VAR / ${VAR})")
		case *syntax.ExtGlob:
			return deny("ssh.glob_denied", "禁止扩展通配符（ExtGlob）")
		case *syntax.FuncDecl:
			return deny("ssh.func_decl", "禁止定义 Shell 函数")
		case *syntax.CoprocClause:
			return deny("ssh.coproc", "禁止协进程 coproc")
		case *syntax.Subshell:
			return deny("ssh.subshell", "禁止子 Shell (...)")
		case *syntax.ArithmCmd:
			return deny("ssh.arithm_cmd", "禁止算术命令 ((...))")
		case *syntax.ArithmExp:
			return deny("ssh.arithm_cmd", "禁止算术展开 $((...))")
		case *syntax.DeclClause:
			return deny("ssh.decl_clause", "禁止 declare/export/eval 等声明语句")
		case *syntax.Redirect:
			op := n.Op.String()
			switch op {
			case ">", ">>", ">|", "&>", "&>>", "<>", ">&":
				return deny("ssh.redirect_write", fmt.Sprintf("禁止文件写入重定向 (%s)", op))
			}
			if n.Word != nil {
				w, eHit, eReason := evalStaticWord(n.Word)
				if eHit != "" {
					return deny(eHit, eReason)
				}
				if strings.Contains(w, "/dev/tcp") || strings.Contains(w, "/dev/udp") {
					return deny("ssh.dev_net", "禁止访问 /dev/tcp 或 /dev/udp")
				}
				if matched, pat := matchBlockedPath(w, rules.BlockedPaths, rules.WorkingDir); matched {
					return deny("ssh.blocked_path", fmt.Sprintf("重定向路径 %q 命中受保护规则 %q", w, pat))
				}
				if len(rules.PathRules) > 0 {
					if ok, hit, reason := checkPathRule(w, rules.PathRules, rules.WorkingDir, opRead); !ok {
						return deny(hit, reason)
					}
				}
			}
		case *syntax.CallExpr:
			if len(n.Assigns) > 0 {
				return deny("ssh.inline_env", "禁止内联环境变量注入（如 LD_PRELOAD=...）")
			}
			if len(n.Args) == 0 {
				return true
			}
			cmdName, eHit, eReason := evalStaticWord(n.Args[0])
			if eHit != "" || cmdName == "" {
				if eHit == "" {
					eHit, eReason = "ssh.dynamic_command", "禁止动态命令名或空命令"
				}
				return deny(eHit, eReason)
			}
			if strings.Contains(cmdName, "/") {
				cmdName = path.Base(cmdName)
			}
			cmdLower := strings.ToLower(cmdName)
			cmds = append(cmds, cmdLower)

			args := make([]string, 0, len(n.Args)-1)
			for _, a := range n.Args[1:] {
				lit, hit, reason := evalStaticWord(a)
				if hit != "" {
					return deny(hit, reason)
				}
				args = append(args, lit)
			}

			if containsFold(rules.DeniedCommands, cmdLower) {
				return deny("ssh.denied_command:"+cmdLower, fmt.Sprintf("命令 %q 在高危禁用黑名单中", cmdLower))
			}

			if cmdLower == "find" {
				for _, a := range args {
					switch a {
					case "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprintf", "-fls":
						return deny("ssh.dangerous_flag:find", fmt.Sprintf("禁止 find 使用危险参数 %s", a))
					}
				}
			}
			if cmdLower == "sed" {
				for _, a := range args {
					if a == "-i" || strings.HasPrefix(a, "-i") || strings.HasPrefix(a, "--in-place") {
						return deny("ssh.dangerous_flag:sed", "禁止 sed 原地修改文件 (-i)")
					}
				}
			}
			if cmdLower == "awk" || cmdLower == "gawk" {
				joined := strings.ToLower(strings.Join(args, " "))
				if strings.Contains(joined, "system(") || strings.Contains(joined, "getline") {
					return deny("ssh.dangerous_flag:awk", "禁止 awk 调用 system() 或 getline")
				}
			}
			subcmd := ""
			if cmdLower == "systemctl" || cmdLower == "docker" {
				subcmd = strings.ToLower(extractSubcommand(cmdLower, args))
			}
			if cmdLower == "systemctl" && subcmd != "" && containsFold([]string{"enable", "disable", "mask", "unmask", "edit", "set-property", "daemon-reexec", "link", "import-environment"}, subcmd) {
				return deny("ssh.dangerous_flag:systemctl", fmt.Sprintf("禁止 systemctl %s", subcmd))
			}
			if cmdLower == "docker" && subcmd != "" && containsFold([]string{"rm", "rmi", "run", "exec", "build", "push", "pull", "kill", "system", "cp", "commit", "load", "save", "volume", "network", "secret", "config"}, subcmd) {
				return deny("ssh.dangerous_flag:docker", fmt.Sprintf("禁止 docker %s", subcmd))
			}

			positional := collectPositionalIndices(args)
			for idx, a := range args {
				if strings.Contains(a, "/dev/tcp") || strings.Contains(a, "/dev/udp") {
					return deny("ssh.dev_net", "禁止访问 /dev/tcp 或 /dev/udp")
				}
				if matched, pat := matchBlockedPath(a, rules.BlockedPaths, rules.WorkingDir); matched {
					return deny("ssh.blocked_path", fmt.Sprintf("参数 %q 命中受保护路径规则 %q", a, pat))
				}
				if strings.HasPrefix(a, "-") && strings.Contains(a, "=") {
					parts := strings.SplitN(a, "=", 2)
					optName, optVal := strings.ToLower(parts[0]), parts[1]
					if matched, pat := matchBlockedPath(optVal, rules.BlockedPaths, rules.WorkingDir); matched {
						return deny("ssh.blocked_path", fmt.Sprintf("选项 %s 路径 %q 命中受保护规则 %q", optName, optVal, pat))
					}
					if len(rules.PathRules) > 0 && (isPathOption(optName) || looksLikePath(optVal)) {
						if ok, hit, reason := checkPathRule(optVal, rules.PathRules, rules.WorkingDir, opRead); !ok {
							return deny(hit, reason)
						}
					}
					continue
				}
				if idx > 0 && isPathOption(strings.ToLower(args[idx-1])) {
					if matched, pat := matchBlockedPath(a, rules.BlockedPaths, rules.WorkingDir); matched {
						return deny("ssh.blocked_path", fmt.Sprintf("参数 %q 命中受保护路径规则 %q", a, pat))
					}
					if len(rules.PathRules) > 0 {
						if ok, hit, reason := checkPathRule(a, rules.PathRules, rules.WorkingDir, opRead); !ok {
							return deny(hit, reason)
						}
					}
					continue
				}
				if len(rules.PathRules) > 0 && shouldCheckAllowedPath(cmdLower, args, idx, a) {
					reqOp := classifyPathOp(cmdLower, positional, idx)
					if ok, hit, reason := checkPathRule(a, rules.PathRules, rules.WorkingDir, reqOp); !ok {
						return deny(hit, reason)
					}
				}
			}

			fullCall := strings.ToLower(cmdLower)
			if subcmd != "" {
				fullCall = cmdLower + " " + subcmd
			} else if len(args) > 0 {
				fullCall = cmdLower + " " + strings.ToLower(args[0])
			}
			for _, ap := range rules.ApprovalCommands {
				apNorm := strings.ToLower(strings.TrimSpace(ap))
				if apNorm == "" {
					continue
				}
				if apNorm == cmdLower || apNorm == fullCall || strings.HasPrefix(fullCall, apNorm+" ") {
					needApproval = true
					approvalHit = "ssh.approval_command:" + ap
					approvalReason = fmt.Sprintf("命令 %q 需要人工审批后执行", ap)
					return true
				}
			}

			if !fromTemplate && !containsFold(rules.AllowedCommands, cmdLower) {
				return deny("ssh.not_allowed_command:"+cmdLower, fmt.Sprintf("命令 %q 不在允许白名单中", cmdLower))
			}
		}
		return true
	})

	if deniedHit != "" {
		return EvalResult{Decision: DecisionDeny, RuleHit: deniedHit, Reason: deniedReason, Commands: cmds}
	}
	if len(cmds) == 0 {
		return EvalResult{Decision: DecisionDeny, RuleHit: "ssh.no_command", Reason: "未检测到可执行的合法命令"}
	}
	if needApproval {
		return EvalResult{Decision: DecisionRequireApproval, RuleHit: approvalHit, Reason: approvalReason, Rewritten: cmd, Commands: cmds}
	}
	return EvalResult{Decision: DecisionAllow, RuleHit: "ssh.allowed", Reason: "所有子命令均通过 Shell AST 校验（执行期将由 Linux Landlock 内核强隔离）", Rewritten: cmd, Commands: cmds}
}

func collectPositionalIndices(args []string) []int {
	var out []int
	for i, a := range args {
		if a == "" || strings.HasPrefix(a, "-") {
			continue
		}
		if i > 0 && isPathOption(strings.ToLower(args[i-1])) {
			continue
		}
		out = append(out, i)
	}
	return out
}

func classifyPathOp(cmdLower string, positional []int, argIdx int) pathOp {
	switch cmdLower {
	case "rm", "rmdir", "unlink":
		return opDelete
	case "touch", "mkdir", "tee", "truncate":
		return opWrite
	case "cp":
		if len(positional) >= 2 && argIdx == positional[len(positional)-1] {
			return opWrite
		}
		return opRead
	case "mv":
		if len(positional) >= 2 && argIdx == positional[len(positional)-1] {
			return opWrite
		}
		return opDelete
	default:
		return opRead
	}
}

func evalStaticWord(w *syntax.Word) (string, string, string) {
	if w == nil || len(w.Parts) == 0 {
		return "", "", ""
	}
	var b strings.Builder
	for _, p := range w.Parts {
		switch pt := p.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(pt.Value, "*?[]") {
				return "", "ssh.glob_denied", fmt.Sprintf("禁止未加引号的通配符参数 (%q)", pt.Value)
			}
			if strings.ContainsAny(pt.Value, "{}") {
				return "", "ssh.glob_denied", fmt.Sprintf("禁止花括号展开 (%q)", pt.Value)
			}
			b.WriteString(pt.Value)
		case *syntax.SglQuoted:
			b.WriteString(pt.Value)
		case *syntax.DblQuoted:
			for _, inner := range pt.Parts {
				switch ipt := inner.(type) {
				case *syntax.Lit:
					b.WriteString(ipt.Value)
				case *syntax.ParamExp:
					return "", "ssh.param_exp_denied", "禁止双引号内的环境变量展开 ($VAR / ${VAR})"
				case *syntax.CmdSubst:
					return "", "ssh.cmd_subst", "禁止命令替换 $(...) 或反引号"
				case *syntax.ArithmExp:
					return "", "ssh.arithm_cmd", "禁止算术展开 $((...))"
				default:
					return "", "ssh.dynamic_arg", "禁止包含动态展开的参数"
				}
			}
		case *syntax.ParamExp:
			return "", "ssh.param_exp_denied", "禁止环境变量或参数展开 ($VAR / ${VAR})"
		case *syntax.CmdSubst:
			return "", "ssh.cmd_subst", "禁止命令替换 $(...) 或反引号"
		case *syntax.ArithmExp:
			return "", "ssh.arithm_cmd", "禁止算术展开 $((...))"
		case *syntax.ExtGlob:
			return "", "ssh.glob_denied", "禁止扩展通配符（ExtGlob）"
		default:
			return "", "ssh.dynamic_arg", "禁止包含动态展开或不支持的 Shell 语法"
		}
	}
	return b.String(), "", ""
}

func extractSubcommand(cmdLower string, args []string) string {
	valueFlags := map[string]bool{}
	if cmdLower == "docker" {
		valueFlags = map[string]bool{"-H": true, "--host": true, "-c": true, "--context": true, "-l": true, "--log-level": true, "--config": true}
	} else if cmdLower == "systemctl" {
		valueFlags = map[string]bool{"-H": true, "--host": true, "-M": true, "--machine": true, "-t": true, "--type": true, "-s": true, "--signal": true, "--root": true, "--state": true, "-p": true, "--property": true, "-n": true, "--lines": true, "-o": true, "--output": true}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		if strings.HasPrefix(a, "-") {
			if strings.Contains(a, "=") {
				continue
			}
			if valueFlags[a] {
				i++
			}
			continue
		}
		return a
	}
	return ""
}

func isPathOption(opt string) bool {
	switch opt {
	case "-f", "--file", "--files-from", "--exclude-from", "--config", "--root", "--chdir", "--directory":
		return true
	}
	return false
}

func looksLikePath(arg string) bool {
	return strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, "./") || strings.HasPrefix(arg, "../") ||
		arg == ".." || arg == "." || strings.HasPrefix(arg, "~") || strings.Contains(arg, "/")
}

func matchBlockedPath(arg string, patterns []string, workingDir string) (bool, string) {
	if arg == "" || len(patterns) == 0 {
		return false, ""
	}
	cleanArg := strings.ToLower(strings.TrimSpace(arg))
	normArg := strings.ToLower(path.Clean(cleanArg))
	candidates := []string{cleanArg, normArg, path.Base(normArg)}
	if !strings.HasPrefix(cleanArg, "/") && strings.TrimSpace(workingDir) != "" {
		joined := strings.ToLower(path.Clean(path.Join(strings.TrimSpace(workingDir), cleanArg)))
		candidates = append(candidates, joined, path.Base(joined))
	}
	baseArg := path.Base(normArg)

	for _, pat := range patterns {
		pl := strings.ToLower(strings.TrimSpace(pat))
		if pl == "" {
			continue
		}
		for _, c := range candidates {
			if strings.Contains(pl, "*") || strings.Contains(pl, "?") {
				if ok, _ := path.Match(pl, c); ok {
					return true, pat
				}
				if ok, _ := path.Match(pl, baseArg); ok {
					return true, pat
				}
			} else if c == pl || strings.Contains(c, pl) {
				return true, pat
			}
		}
	}
	return false, ""
}

var pathArgCommands = map[string]bool{
	"ls": true, "cat": true, "tail": true, "head": true, "stat": true,
	"du": true, "df": true, "find": true, "wc": true, "sort": true,
	"uniq": true, "file": true, "tree": true, "grep": true,
	"touch": true, "mkdir": true, "tee": true, "truncate": true,
	"cp": true, "mv": true, "rm": true, "rmdir": true, "unlink": true,
}

func shouldCheckAllowedPath(cmdLower string, args []string, idx int, arg string) bool {
	if arg == "" || strings.HasPrefix(arg, "-") {
		return false
	}
	if looksLikePath(arg) {
		return true
	}
	if !pathArgCommands[cmdLower] {
		return false
	}
	if cmdLower == "grep" {
		hasPatternFlag := false
		nonFlagSeen := 0
		for i := 0; i < idx; i++ {
			prev := args[i]
			if prev == "-e" || prev == "-f" || prev == "--regexp" || prev == "--file" {
				hasPatternFlag = true
				continue
			}
			if strings.HasPrefix(prev, "-") {
				continue
			}
			if i > 0 && (args[i-1] == "-e" || args[i-1] == "-f") {
				continue
			}
			nonFlagSeen++
		}
		if !hasPatternFlag && nonFlagSeen == 0 {
			return false
		}
	}
	if idx > 0 {
		prev := args[idx-1]
		if prev == "-n" || prev == "-c" || prev == "-d" || prev == "-maxdepth" || prev == "-mindepth" || prev == "--lines" || prev == "--bytes" {
			return false
		}
	}
	return true
}

// EffectivePathPermissions computes Landlock-exact additive union permissions
// across all matching ancestor PathRules for resolvedPath.
func EffectivePathPermissions(resolvedPath string, rules []PathRule) (canRead, canWrite, canDelete, matched bool) {
	clean := path.Clean(strings.TrimSpace(resolvedPath))
	for _, r := range rules {
		p := strings.TrimSpace(r.Path)
		if p == "" {
			continue
		}
		pClean := path.Clean(p)
		if pClean == "/" || clean == pClean || strings.HasPrefix(clean, pClean+"/") {
			matched = true
			if r.Read {
				canRead = true
			}
			if r.Write {
				canWrite = true
			}
			if r.Delete {
				canDelete = true
			}
		}
	}
	return
}

func checkPathRule(arg string, rules []PathRule, workingDir string, reqOp pathOp) (bool, string, string) {
	trimmed := strings.TrimSpace(arg)
	if trimmed == "" {
		return true, "", ""
	}
	if strings.HasPrefix(trimmed, "~") {
		return false, "ssh.path_not_allowed", fmt.Sprintf("启用目录权限控制时禁止使用 ~ 路径 (%q)", trimmed)
	}
	var resolved string
	if strings.HasPrefix(trimmed, "/") {
		resolved = path.Clean(trimmed)
	} else {
		wd := strings.TrimSpace(workingDir)
		if wd == "" || !strings.HasPrefix(wd, "/") {
			return false, "ssh.relative_path_denied", fmt.Sprintf("启用目录权限控制时禁止使用相对路径 %q（请配置默认工作目录或使用绝对路径）", trimmed)
		}
		resolved = path.Clean(path.Join(wd, trimmed))
	}

	canR, canW, canD, matched := EffectivePathPermissions(resolved, rules)
	if !matched {
		return false, "ssh.path_not_allowed", fmt.Sprintf("路径 %q（解析为 %q）不在授权目录列表中", trimmed, resolved)
	}
	switch reqOp {
	case opRead:
		if !canR {
			return false, "ssh.path_op_denied:read", fmt.Sprintf("路径 %q 未授予读取 (read) 权限", resolved)
		}
	case opWrite:
		if !canW {
			return false, "ssh.path_op_denied:write", fmt.Sprintf("路径 %q 未授予写入 (write) 权限", resolved)
		}
	case opDelete:
		if !canD {
			return false, "ssh.path_op_denied:delete", fmt.Sprintf("路径 %q 未授予删除 (delete) 权限", resolved)
		}
	}
	return true, "", ""
}
