package guard

import (
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf16"
)

// 删除 / 移动 / 覆盖类动词。cmd 与 PowerShell 共有部分合并，短别名只在 PowerShell 下生效。
var verbs = map[string]bool{
	"del": true, "erase": true, "rd": true, "rmdir": true, "rm": true,
	"move": true, "mv": true, "ren": true, "rename": true,
	"format": true, "deltree": true, "shred": true, "sdelete": true,
	"remove-item": true, "clear-content": true, "set-content": true, "out-file": true,
	"move-item": true, "rename-item": true, "remove-itemproperty": true,
	"clear-disk": true, "format-volume": true, "remove-partition": true,
	"cipher":   true, // 后面再看是否 /w
	"robocopy": true, // 后面再看是否 /mir /purge
}

// PowerShell 独有的短别名（cmd 下 sc 是服务控制，不能一刀切）。
var psAliasVerbs = map[string]bool{
	"ri": true, "mi": true, "clc": true, "sc": true, "rni": true, "ni": true,
}

type segment struct {
	tokens   []string
	fromPipe bool
}

func hasDangerVerb(tokens []string, psMode bool) bool {
	for _, t := range tokens {
		l := strings.ToLower(strings.Trim(t, `"'`))
		if verbs[l] || (psMode && psAliasVerbs[l]) {
			return true
		}
	}
	return false
}

func hasCwdChange(tokens []string) bool {
	for _, t := range tokens {
		switch strings.ToLower(strings.Trim(t, `"'`)) {
		case "cd", "chdir", "pushd", "popd", "set-location", "sl":
			return true
		}
	}
	return false
}

// isShellWrapper 判断 token 是否是外层命令包装器（如 ps: / cmd / powershell / pwsh / call / start）。
func isShellWrapper(tok string) bool {
	l := strings.ToLower(strings.Trim(tok, `"'`))
	if l == "ps:" || l == "call" || l == "start" {
		return true
	}
	if i := strings.LastIndexAny(l, `\/`); i >= 0 {
		l = l[i+1:]
	}
	l = strings.TrimSuffix(l, ".exe")
	return l == "cmd" || l == "powershell" || l == "pwsh"
}

// findVerb 返回段内的破坏性动词与其后的参数。
// 仅检查段首或外层包装器（ps: / cmd /c / powershell -c 等）之后的动词，
// 避免误杀 `echo del C:\Users\...\a.txt` 或 `findstr remove-item ...` 这类纯读取命令。
func findVerb(seg []string, psMode bool) (string, []string) {
	if len(seg) == 0 {
		return "", nil
	}
	start := 0
	// 跳过开头的包装器及其参数（如 powershell.exe -NoProfile -ExecutionPolicy Bypass -Command）
	for start < len(seg) {
		if isShellWrapper(seg[start]) {
			start++
			for start < len(seg) {
				l := strings.ToLower(strings.Trim(seg[start], `"'`))
				if l == "/c" || l == "/k" || l == "-c" || l == "-command" {
					start++
					break
				}
				if strings.HasPrefix(l, "-") || strings.HasPrefix(l, "/") {
					start++
					// 跳过带值的常见选项（如 -ExecutionPolicy Bypass）
					if l == "-executionpolicy" || l == "-ep" || l == "-windowstyle" || l == "-w" {
						if start < len(seg) {
							start++
						}
					}
					continue
				}
				break
			}
			continue
		}
		break
	}
	if start >= len(seg) {
		return "", nil
	}

	head := strings.ToLower(strings.Trim(seg[start], `"'`))
	if !verbs[head] && !(psMode && psAliasVerbs[head]) {
		return "", nil
	}
	// cipher 只在带 /w 时算破坏性
	if head == "cipher" && !containsFold(seg[start:], "/w") {
		return "", nil
	}
	// robocopy 只在镜像/清除时算破坏性
	if head == "robocopy" && !containsFold(seg[start:], "/mir") && !containsFold(seg[start:], "/purge") {
		return "", nil
	}
	return head, seg[start+1:]
}

func containsFold(tokens []string, want string) bool {
	for _, t := range tokens {
		if strings.EqualFold(t, want) {
			return true
		}
	}
	return false
}

// stripSwitch 去掉 /s /q -Recurse -Force 这类开关，留下候选路径。
// PowerShell 的冒号传参（-Path:C:\x、-LiteralPath:C:\x）要取冒号后的值，不能整段丢掉。
func stripSwitch(args []string) []string {
	var out []string
	for _, a := range args {
		if a == "" {
			continue
		}
		if strings.HasPrefix(a, "-") {
			if i := strings.Index(a, ":"); i > 0 && i+1 < len(a) {
				out = append(out, a[i+1:])
			}
			continue
		}
		if strings.HasPrefix(a, "/") {
			continue
		}
		out = append(out, a)
	}
	return out
}

// tokenize 按空白切分，引号内的空格不切（引号本身不保留）；
// shell 元字符与换行单独成 token，供 splitSegments 切段。
func tokenize(s string) []string {
	var out []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch {
		case inSingle:
			if r == '\'' {
				inSingle = false
				continue
			}
			cur.WriteRune(r)
		case inDouble:
			if r == '"' {
				inDouble = false
				continue
			}
			cur.WriteRune(r)
		case r == '\'':
			inSingle = true
		case r == '"':
			inDouble = true
		case r == ' ' || r == '\t':
			flush()
		case r == '\r' || r == '\n':
			flush()
			if n := len(out); n == 0 || out[n-1] != "\n" {
				out = append(out, "\n")
			}
		case r == '&' || r == '|' || r == ';':
			flush()
			out = append(out, string(r))
		case r == '>':
			flush()
			out = append(out, ">")
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}

// expandQuoted 处理 `powershell -c "ri C:\x"` 或 `powershell -c "echo hi; ri C:\x"` 这类把命令包在引号里的形式：
// 引号内容默认保留整体（可能是带空格的路径，不能拆），
// 但若紧跟在 cmd /c、powershell -c / -Command 之后，或首词本身就是命令/动词，则递归拆开再扫。
func expandQuoted(tokens []string, psMode bool) []string {
	var out []string
	seenShell := false
	expectCmdStr := false
	for _, t := range tokens {
		if t == "&" || t == "|" || t == ";" || t == "\n" {
			seenShell = false
			expectCmdStr = false
			out = append(out, t)
			continue
		}
		l := strings.ToLower(strings.Trim(t, `"'`))
		base := l
		if i := strings.LastIndexAny(base, `\/`); i >= 0 {
			base = base[i+1:]
		}
		base = strings.TrimSuffix(base, ".exe")
		if base == "cmd" || base == "powershell" || base == "pwsh" {
			seenShell = true
			expectCmdStr = false
			out = append(out, t)
			continue
		}
		if seenShell && (l == "/c" || l == "/k" || l == "-c" || l == "-command") {
			expectCmdStr = true
			out = append(out, t)
			continue
		}
		if !strings.ContainsAny(t, " \t;|&>\n") {
			if expectCmdStr && !strings.HasPrefix(l, "-") && !strings.HasPrefix(l, "/") {
				expectCmdStr = false
				seenShell = false
			}
			out = append(out, t)
			continue
		}
		first := t
		if i := strings.IndexAny(t, " \t;|&>\n"); i >= 0 {
			first = t[:i]
		}
		if expectCmdStr || isCommandWord(first, psMode) {
			expectCmdStr = false
			seenShell = false
			out = append(out, expandQuoted(tokenize(t), psMode)...)
			continue
		}
		out = append(out, t)
	}
	return out
}

// isCommandWord 判断一个词是否像命令/动词（用于决定引号内容能否拆开）。
func isCommandWord(w string, psMode bool) bool {
	l := strings.ToLower(w)
	if verbs[l] || (psMode && psAliasVerbs[l]) {
		return true
	}
	switch l {
	case "cd", "chdir", "pushd", "popd", "set-location", "sl",
		"powershell", "powershell.exe", "pwsh", "cmd", "cmd.exe":
		return true
	}
	return false
}

// splitSegments 按 && || | ; & 与换行切段，并标记是否紧跟管道符 `|`。
func splitSegments(tokens []string) []segment {
	var segs []segment
	var cur []string
	fromPipe := false
	for i := 0; i < len(tokens); i++ {
		t := tokens[i]
		switch t {
		case "|":
			if len(cur) > 0 {
				segs = append(segs, segment{tokens: cur, fromPipe: fromPipe})
				cur = nil
			}
			// 区分单个管道 `|` 与逻辑或 `||`
			if i+1 < len(tokens) && tokens[i+1] == "|" {
				i++
				fromPipe = false
			} else {
				fromPipe = true
			}
		case "&", ";", "\n":
			if len(cur) > 0 {
				segs = append(segs, segment{tokens: cur, fromPipe: fromPipe})
				cur = nil
			}
			fromPipe = false
		default:
			cur = append(cur, t)
		}
	}
	if len(cur) > 0 {
		segs = append(segs, segment{tokens: cur, fromPipe: fromPipe})
	}
	return segs
}

func isPowerShell(cmdline string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(cmdline)), "ps:")
}

// detectPSMode 判定这条命令该按 PowerShell 语义解析：
// 既认 ps: 前缀，也认显式调用 powershell / powershell.exe / pwsh（含完整路径）。
func detectPSMode(cmdline string) bool {
	if isPowerShell(cmdline) {
		return true
	}
	for _, t := range tokenize(cmdline) {
		name := strings.ToLower(strings.Trim(t, `"'`))
		if i := strings.LastIndexAny(name, `\/`); i >= 0 {
			name = name[i+1:]
		}
		name = strings.TrimSuffix(name, ".exe")
		if name == "powershell" || name == "pwsh" {
			return true
		}
	}
	return false
}

func splitPSPrefix(cmdline string) (bool, string) {
	t := strings.TrimSpace(cmdline)
	if strings.HasPrefix(strings.ToLower(t), "ps:") {
		return true, strings.TrimSpace(t[3:])
	}
	return false, t
}

// ---- -EncodedCommand ----

func matchEncodedFlag(tok string) (isFlag, needPS bool) {
	switch strings.ToLower(strings.Trim(tok, `"'`)) {
	case "-encodedcommand", "-enc", "-ec":
		return true, false
	case "-e":
		return true, true
	}
	return false, false
}

func hasEncodedFlag(cmdline string, psMode bool) bool {
	for _, t := range tokenize(cmdline) {
		if isFlag, needPS := matchEncodedFlag(t); isFlag && (!needPS || psMode) {
			return true
		}
	}
	return false
}

func decodeEncoded(cmdline string, psMode bool) ([]string, bool) {
	tokens := tokenize(cmdline)
	var out []string
	for i := 0; i < len(tokens); i++ {
		isFlag, needPS := matchEncodedFlag(tokens[i])
		if !isFlag || (needPS && !psMode) {
			continue
		}
		payload := ""
		if i+1 < len(tokens) {
			payload = strings.Trim(tokens[i+1], `"'`)
		}
		if payload == "" {
			return nil, false
		}
		plain, err := decodeUTF16LEBase64(payload)
		if err != nil {
			return nil, false
		}
		out = append(out, plain)
	}
	return out, true
}

func decodeUTF16LEBase64(s string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(s)
		if err != nil {
			return "", err
		}
	}
	if len(raw) == 0 || len(raw)%2 != 0 {
		return "", fmt.Errorf("不是 UTF-16LE 编码")
	}
	u := make([]uint16, len(raw)/2)
	for i := 0; i < len(u); i++ {
		u[i] = uint16(raw[i*2]) | uint16(raw[i*2+1])<<8
	}
	plain := string(utf16.Decode(u))
	if !hasPrintable(plain) {
		return "", fmt.Errorf("解码结果不可读")
	}
	return plain, nil
}

func hasPrintable(s string) bool {
	if s == "" {
		return false
	}
	ok := 0
	total := 0
	for _, r := range s {
		total++
		if r == '\t' || r == '\r' || r == '\n' || (r >= 0x20 && r != 0x7f) {
			ok++
		}
	}
	return ok*2 >= total
}
