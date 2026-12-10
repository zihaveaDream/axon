package guard

import (
	"os"
	"path/filepath"
	"strings"
)

// expandPercent 展开 cmd 风格的 %NAME%。
func expandPercent(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '%' {
			b.WriteByte(s[i])
			i++
			continue
		}
		j := strings.IndexByte(s[i+1:], '%')
		if j < 0 {
			b.WriteString(s[i:])
			break
		}
		name := s[i+1 : i+1+j]
		if name == "" {
			b.WriteByte('%')
			i++
			continue
		}
		if v := os.Getenv(name); v != "" {
			b.WriteString(v)
		} else {
			b.WriteString(s[i : i+2+j])
		}
		i += j + 2
	}
	return b.String()
}

// ExpandEnv 展开 %NAME%（cmd）与 $env:NAME（PowerShell）两种写法。
// 手写扫描而不用 regexp：不为一个小功能拉进整个 regexp 包（二进制会大 300KB+）。
func ExpandEnv(s string) string {
	s = expandPercent(s)
	lower := strings.ToLower(s)
	var b strings.Builder
	for i := 0; ; {
		idx := strings.Index(lower[i:], "$env:")
		if idx < 0 {
			b.WriteString(s[i:])
			break
		}
		idx += i
		b.WriteString(s[i:idx])
		rest := s[idx+5:]
		j := 0
		for j < len(rest) && (isAlnum(rest[j]) || rest[j] == '_') {
			j++
		}
		if j == 0 {
			b.WriteString(s[idx : idx+5])
			i = idx + 5
			continue
		}
		name := rest[:j]
		if v := os.Getenv(name); v != "" {
			b.WriteString(v)
		} else {
			b.WriteString(s[idx : idx+5+j])
		}
		i = idx + 5 + j
	}
	return b.String()
}

func expandHome(s, profile string) string {
	if profile == "" {
		profile = os.Getenv("USERPROFILE")
	}
	if profile == "" {
		return s
	}
	// PowerShell 的 ~ 与 ~\xxx / ~/xxx
	if s == "~" {
		return profile
	}
	if strings.HasPrefix(s, `~\`) || strings.HasPrefix(s, "~/") {
		return profile + s[1:]
	}
	// PowerShell 内置变量 $HOME / ${HOME}（大小写不敏感）
	lower := strings.ToLower(s)
	if lower == "$home" || lower == "${home}" {
		return profile
	}
	if strings.HasPrefix(lower, `$home\`) || strings.HasPrefix(lower, "$home/") {
		return profile + s[5:]
	}
	if strings.HasPrefix(lower, `${home}\`) || strings.HasPrefix(lower, "${home}/") {
		return profile + s[7:]
	}
	return s
}

func stripExtendedPrefix(p string) string {
	for _, pfx := range []string{`\\?\`, `\\.\`, `\??\`} {
		if strings.HasPrefix(p, pfx) && len(p) > len(pfx) {
			return p[len(pfx):]
		}
	}
	return p
}

func isAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// Normalize 归一化路径：剥离 \\?\ 扩展前缀 → 展开环境变量与 ~/$HOME →
// 相对/盘根相对路径按 cwd 补全 → Clean → 统一分隔符 → 转小写。
// 这是前缀匹配的唯一入口，保证大小写、斜杠、.. 与扩展路径都不成为绕过手段。
func Normalize(p, cwd string) string {
	return normalizeWithProfile(p, cwd, os.Getenv("USERPROFILE"))
}

func normalizeWithProfile(p, cwd, userProfile string) string {
	p = strings.TrimSpace(p)
	p = strings.Trim(p, `"'`)
	p = stripExtendedPrefix(p)
	p = expandHome(p, userProfile)
	p = ExpandEnv(p)
	p = stripExtendedPrefix(p)
	if p == "" {
		p = "."
	}
	p = strings.ReplaceAll(p, "/", `\`)

	// 处理 Windows 盘根相对路径（如 \Windows\win.ini），相对当前工作目录所在盘符而非 cwd 本身。
	if strings.HasPrefix(p, `\`) && !strings.HasPrefix(p, `\\`) {
		base := cwd
		if base == "" {
			if wd, err := os.Getwd(); err == nil {
				base = wd
			}
		}
		if len(base) >= 2 && isAlpha(base[0]) && base[1] == ':' {
			p = base[:2] + p
		}
	} else if !isAbsPath(p) {
		base := cwd
		if base == "" {
			if wd, err := os.Getwd(); err == nil {
				base = wd
			}
		}
		if base != "" {
			p = filepath.Join(base, p)
		}
	}

	p = filepath.Clean(p)
	p = strings.ReplaceAll(p, "/", `\`)
	return strings.ToLower(p)
}

func isAbsPath(p string) bool {
	if filepath.IsAbs(p) {
		return true
	}
	// 手写的 C:\ / C:/ 也当绝对路径（跨平台测试下非 Windows 的 filepath.IsAbs 不认盘符）
	if len(p) >= 3 && isAlpha(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return false
}

// isUnder 判断 path 是否等于 dir 或位于其下（前缀匹配，按目录边界）。
func isUnder(path, dir string) bool {
	if dir == "" {
		return false
	}
	dir = strings.TrimSuffix(dir, `\`)
	if path == dir {
		return true
	}
	return strings.HasPrefix(path, dir+`\`)
}

// isDriveRoot 判断是否盘符根目录（C:\、C:\*、C:\*.*）。
func isDriveRoot(p string) bool {
	p = strings.TrimSuffix(p, `\*.*`)
	p = strings.TrimSuffix(p, `\*`)
	p = strings.TrimSuffix(p, `\`)
	return len(p) == 2 && isAlpha(p[0]) && p[1] == ':'
}
