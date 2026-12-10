// Package guard 在被控端执行前做「误删防护」预检：命中保护目录的删除/覆盖类操作一律拒绝。
//
// 设计定位：防的是手滑与误判（AI 把路径写错、顺手 del /s /q），不是防刻意绕过。
// 刻意绕过（变量拼接、下载脚本再执行）只能靠系统层（受限账户、ACL、VSS）。
package guard

import (
	"fmt"
	"path/filepath"
	"strings"
)

// 拦截模式，写进 trace 的 mode 字段。
const (
	ModeGuard    = "guard"
	ModeReadOnly = "readonly"
)

// ExitBlocked 拦截时的退出码，与控制端的 -1（执行异常）区分开。
const ExitBlocked = -2

// Options 建 Guard 的入参。
type Options struct {
	// Enabled 是否启用高危操作预检（-guard，默认开）。
	Enabled bool
	// ReadOnly 只读硬模式（-readonly），优先于 Enabled。
	ReadOnly bool
	// ExtraProtect 额外保护的目录前缀（-protect，可多次）。
	ExtraProtect []string
	// UserProfile 用来展开默认保护目录与 ~/$HOME，测试里可注入。
	UserProfile string
}

// Decision 预检结论。
type Decision struct {
	Blocked bool
	Rule    string
	Path    string
	Detail  string
}

// Message 给控制端看的拒绝回执。
func (d Decision) Message() string {
	if !d.Blocked {
		return ""
	}
	var b strings.Builder
	b.WriteString("已拒绝执行（退出码 -2）\n")
	b.WriteString("  规则: " + d.Rule + "\n")
	if d.Path != "" {
		b.WriteString("  路径: " + d.Path + "\n")
	}
	if d.Detail != "" {
		b.WriteString("  说明: " + d.Detail + "\n")
	}
	b.WriteString("  该操作命中受保护目录；如确需删除，请在本机手工执行或先用 !download 备份。")
	return b.String()
}

// Guard 无状态并发安全（构造后只读），可被多个会话共用。
type Guard struct {
	enabled     bool
	readonly    bool
	userProfile string
	protect     []string // 已归一化的小写目录前缀
}

// New 创建 Guard，并展开默认保护目录。
func New(o Options) *Guard {
	g := &Guard{
		enabled:     o.Enabled,
		readonly:    o.ReadOnly,
		userProfile: o.UserProfile,
	}
	if g.readonly {
		g.enabled = true
	}
	for _, p := range DefaultProtect(o.UserProfile) {
		g.protect = append(g.protect, normalizeWithProfile(p, "", o.UserProfile))
	}
	for _, p := range o.ExtraProtect {
		if strings.TrimSpace(p) == "" {
			continue
		}
		g.protect = append(g.protect, normalizeWithProfile(p, "", o.UserProfile))
	}
	return g
}

// DefaultProtect 内置保护目录：用户常见资料目录 + 系统目录。
func DefaultProtect(userProfile string) []string {
	var out []string
	if userProfile != "" {
		for _, sub := range []string{"Desktop", "Documents", "Pictures", "Downloads"} {
			out = append(out, filepath.Join(userProfile, sub))
		}
	}
	out = append(out, `C:\Windows`)
	return out
}

// ReadOnly 是否处于只读硬模式。
func (g *Guard) ReadOnly() bool { return g != nil && g.readonly }

// Mode 当前生效的模式标签（未启用时返回空串）。
func (g *Guard) Mode() string {
	switch {
	case g == nil:
		return ""
	case g.readonly:
		return ModeReadOnly
	case g.enabled:
		return ModeGuard
	}
	return ""
}

// ProtectDirs 返回已归一化的保护目录，供提示与排查。
func (g *Guard) ProtectDirs() []string {
	if g == nil {
		return nil
	}
	out := make([]string, len(g.protect))
	copy(out, g.protect)
	return out
}

// ---- 对外检查入口 ----

// CheckCommand 检查一条待执行命令。cwd 是 agent 当前工作目录，用于解析相对路径。
func (g *Guard) CheckCommand(cmdline, cwd string) Decision {
	if g == nil || (!g.enabled && !g.readonly) {
		return Decision{}
	}
	psMode := detectPSMode(cmdline)

	if g.readonly {
		if d := checkReadOnly(cmdline, psMode); d.Blocked {
			return d
		}
		// 只读模式下白名单已经挡住了写操作，但仍跑一遍高危扫描兜底。
		return g.scanAll(cmdline, cwd, psMode)
	}
	return g.scanAll(cmdline, cwd, psMode)
}

// CheckScript 检查即将落盘执行的脚本内容。-readonly 下直接拒绝。
func (g *Guard) CheckScript(interp byte, script []byte, cwd string) Decision {
	if g == nil {
		return Decision{}
	}
	if g.readonly {
		return Decision{
			Blocked: true,
			Rule:    "readonly_script",
			Detail:  "只读模式（-readonly）下禁止执行任何脚本",
		}
	}
	if !g.enabled {
		return Decision{}
	}
	// 脚本按 PowerShell 语义扫：短别名在脚本里也会出现
	return g.scanAll(string(script), cwd, true)
}

// scanAll 先解 -EncodedCommand，再对每条明文跑规则。
// `-encodedcommand` / `-enc` / `-ec` 无歧义，无条件检查；
// `-e` 太常见（procdump -e、netstat -e、pip install -e、node -e），只在 psMode 下当编码参数。
func (g *Guard) scanAll(cmdline, cwd string, psMode bool) Decision {
	texts := []string{cmdline}
	decoded, ok := decodeEncoded(cmdline, psMode)
	if !ok || (len(decoded) == 0 && hasEncodedFlag(cmdline, psMode)) {
		return Decision{
			Blocked: true,
			Rule:    "ps_encoded_undecodable",
			Detail:  "命令含 -EncodedCommand 但无法按 UTF-16LE Base64 解码，保守拦截",
		}
	}
	texts = append(texts, decoded...)
	for _, t := range texts {
		if d := g.scanOne(t, cwd, psMode); d.Blocked {
			return d
		}
	}
	return Decision{}
}

// scanOne 段级扫描：切分 && || | ; & 与换行后逐段看动词与目标。
func (g *Guard) scanOne(text, cwd string, psMode bool) Decision {
	tokens := expandQuoted(tokenize(text), psMode)
	if len(tokens) == 0 {
		return Decision{}
	}

	// cd / Set-Location 与高危动词拼在同一条命令里：无法可靠推断目标，直接拦。
	if hasCwdChange(tokens) && hasDangerVerb(tokens, psMode) {
		return Decision{
			Blocked: true,
			Rule:    "cmd_cwd_mix",
			Detail:  "同一条命令里混用目录切换与删除/覆盖操作，无法确定目标路径，保守拦截",
		}
	}

	segs := splitSegments(tokens)
	for i, seg := range segs {
		if d := g.checkRedirect(seg.tokens, cwd); d.Blocked {
			return d
		}
		verb, args := findVerb(seg.tokens, psMode)
		if verb == "" {
			continue
		}
		cands := stripSwitch(args)
		if len(cands) == 0 {
			// 若通过管道从上一段接收路径（如 gci C:\Users\alice\Documents | ri），合并上一段的路径候选。
			if seg.fromPipe && i > 0 {
				cands = append(cands, stripSwitch(segs[i-1].tokens[1:])...)
			}
			// 仍无显式目标（如 del /s /q）等价于对当前目录下手。
			if len(cands) == 0 {
				cands = []string{"*"}
			}
		}
		for _, c := range cands {
			np := normalizeWithProfile(c, cwd, g.userProfile)
			if isDriveRoot(np) {
				return Decision{
					Blocked: true,
					Rule:    "drive_root_delete",
					Path:    np,
					Detail:  fmt.Sprintf("%s 试图动盘符根目录", verb),
				}
			}
			for _, pd := range g.protect {
				if isUnder(np, pd) {
					return Decision{
						Blocked: true,
						Rule:    "protected_path",
						Path:    np,
						Detail:  fmt.Sprintf("%s 命中受保护目录 %s", verb, pd),
					}
				}
			}
		}
	}
	return Decision{}
}

// checkRedirect 单独拦重定向覆盖（单个 > 且不是 >> 追加、不是 2>&1）。
func (g *Guard) checkRedirect(seg []string, cwd string) Decision {
	for i := 0; i < len(seg); i++ {
		if seg[i] != ">" {
			continue
		}
		if i+1 < len(seg) && seg[i+1] == ">" {
			i++ // >> 是追加，不算覆盖（只读模式已被元字符规则拦下）
			continue
		}
		target := ""
		if i+1 < len(seg) {
			target = seg[i+1]
		}
		if target == "" || strings.HasPrefix(target, "&") {
			continue
		}
		np := normalizeWithProfile(target, cwd, g.userProfile)
		for _, pd := range g.protect {
			if isUnder(np, pd) {
				return Decision{
					Blocked: true,
					Rule:    "redirect_truncate",
					Path:    np,
					Detail:  "重定向覆盖符 > 会截断受保护目录下的文件",
				}
			}
		}
	}
	return Decision{}
}

// ---- 只读硬模式 ----

var readOnlyCmdVerbs = map[string]bool{
	"dir": true, "type": true, "more": true, "findstr": true, "find": true,
	"tasklist": true, "whoami": true, "hostname": true, "ver": true, "vol": true,
	"ipconfig": true, "netstat": true, "systeminfo": true,
	"ping": true, "tracert": true, "nslookup": true, "tree": true, "fc": true,
	"chcp": true, "set": true, "echo": true, "where": true,
}

var readOnlyPSVerbs = []string{
	"get-", "select-", "where-", "measure-", "sort-", "format-", "convertto-", "convertfrom-",
	"out-string", "write-output", "write-host", "test-path", "resolve-path",
}

var readOnlyPSAliases = map[string]bool{
	"gci": true, "ls": true, "dir": true, "gc": true, "cat": true, "type": true,
	"gps": true, "select": true, "where": true, "measure": true, "sort": true,
	"ft": true, "fl": true, "gm": true,
}

var shellMeta = []string{"&&", "||", "|", ">>", ">", "<", ";", "`", "$(", "&", "\r", "\n"}

func checkReadOnly(cmdline string, psMode bool) Decision {
	_, body := splitPSPrefix(cmdline)
	if hasShellMeta(body) {
		return Decision{
			Blocked: true,
			Rule:    "readonly_metachar",
			Detail:  "只读模式禁止 shell 拼接与重定向元字符（& && || | > >> < ; ` $()）",
		}
	}
	tokens := tokenize(body)
	if len(tokens) == 0 {
		return Decision{}
	}
	head := strings.ToLower(tokens[0])
	if psMode {
		if readOnlyPSAliases[head] {
			return Decision{}
		}
		for _, p := range readOnlyPSVerbs {
			if strings.HasPrefix(head, p) {
				return Decision{}
			}
		}
		return Decision{
			Blocked: true,
			Rule:    "readonly_not_allowlisted",
			Detail:  "只读模式只放行只读 cmdlet，命令 " + head + " 不在白名单",
		}
	}
	if readOnlyCmdVerbs[head] {
		return Decision{}
	}
	return Decision{
		Blocked: true,
		Rule:    "readonly_not_allowlisted",
		Detail:  "只读模式只放行只读命令，命令 " + head + " 不在白名单",
	}
}

func hasShellMeta(s string) bool {
	for _, m := range shellMeta {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}
