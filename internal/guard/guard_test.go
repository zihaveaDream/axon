package guard

import (
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf16"
)

const testProfile = `C:\Users\alice`

func newGuard(t *testing.T, extra ...string) *Guard {
	t.Helper()
	return New(Options{Enabled: true, UserProfile: testProfile, ExtraProtect: extra})
}

func newReadOnly(t *testing.T) *Guard {
	t.Helper()
	return New(Options{Enabled: true, ReadOnly: true, UserProfile: testProfile})
}

func encodePS(t *testing.T, script string) string {
	t.Helper()
	u := utf16.Encode([]rune(script))
	buf := make([]byte, len(u)*2)
	for i, v := range u {
		buf[i*2] = byte(v)
		buf[i*2+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

// 1. 路径归一化：大小写、斜杠、..、环境变量、~、$HOME、\\?\、盘根相对路径都要收敛到同一形态。
func TestNormalize(t *testing.T) {
	t.Setenv("USERPROFILE", testProfile)
	cases := []struct{ in, cwd, want string }{
		{`C:\Users\alice\Documents`, "", `c:\users\alice\documents`},
		{`c:/users/alice/documents/`, "", `c:\users\alice\documents`},
		{`C:\Users\alice\Documents\..\Documents\a.txt`, "", `c:\users\alice\documents\a.txt`},
		{`%USERPROFILE%\Documents`, "", `c:\users\alice\documents`},
		{`$env:USERPROFILE\Desktop`, "", `c:\users\alice\desktop`},
		{`~\Documents\a.txt`, "", `c:\users\alice\documents\a.txt`},
		{`$HOME\Desktop\b.txt`, "", `c:\users\alice\desktop\b.txt`},
		{`\\?\C:\Users\alice\Documents\a.txt`, "", `c:\users\alice\documents\a.txt`},
		{`\Windows\win.ini`, `C:\temp`, `c:\windows\win.ini`},
		{`*`, `C:\Users\alice\Documents`, `c:\users\alice\documents\*`},
		{`.`, `C:\Users\alice\Documents`, `c:\users\alice\documents`},
		{`sub\..\..\Desktop\x.docx`, `C:\Users\alice\Documents`, `c:\users\alice\desktop\x.docx`},
	}
	for _, c := range cases {
		if got := Normalize(c.in, c.cwd); got != c.want {
			t.Fatalf("Normalize(%q, %q) = %q，期望 %q", c.in, c.cwd, got, c.want)
		}
	}
}

func TestIsUnderRespectsDirectoryBoundary(t *testing.T) {
	if isUnder(`c:\users\alice\documents2\a.txt`, `c:\users\alice\documents`) {
		t.Fatal("documents2 不应被当成 documents 的子路径")
	}
	if !isUnder(`c:\users\alice\documents`, `c:\users\alice\documents`) {
		t.Fatal("目录本身应算命中")
	}
}

// 2. CWD 在受保护目录内执行 del *：靠 CWD 解析绝对路径后命中。
func TestBlockDeleteWildcardInProtectedCwd(t *testing.T) {
	g := newGuard(t)
	d := g.CheckCommand(`del /f /s /q *`, `C:\Users\alice\Documents`)
	if !d.Blocked {
		t.Fatal("受保护目录下的 del * 应被拦截")
	}
	if d.Rule != "protected_path" || d.Path != `c:\users\alice\documents\*` {
		t.Fatalf("规则或路径不对: %+v", d)
	}
}

// 3. PowerShell 短别名、扩展路径、~/$HOME、管道删除与 Set-Content/Out-File。
func TestPowerShellAliasesAndBypassHardeningBlocked(t *testing.T) {
	g := newGuard(t)
	cases := []string{
		`ps: ri C:\Users\alice\Desktop\a.txt`,
		`ps: Remove-Item -Recurse -Force C:\Users\alice\Documents\proj`,
		`ps: clc C:\Users\alice\Documents\a.txt`,
		`ps: sc C:\Users\alice\Documents\a.txt -Value 'x'`,
		`ps: Out-File -FilePath C:\Users\alice\Desktop\b.txt`,
		`ps: mi C:\Users\alice\Pictures\a.jpg C:\temp\a.jpg`,
		`ps: ri ~\Documents\a.txt`,
		`ps: ri $HOME\Desktop\b.txt`,
		`del \\?\C:\Users\alice\Documents\a.txt`,
		`del \Windows\win.ini`,
		`ps: Get-ChildItem C:\Users\alice\Documents | Remove-Item`,
		`powershell -c "echo hi; ri C:\Users\alice\Documents\a.txt"`,
		`cmd /c "echo y | del C:\Users\alice\Documents\a.txt"`,
	}
	for _, c := range cases {
		if d := g.CheckCommand(c, `C:\temp`); !d.Blocked {
			t.Fatalf("%q 应被拦截，实际放行", c)
		}
	}
}

// 非包装器命令参数里出现动词字样不应误杀（如 echo / findstr）。
func TestReadCommandsWithVerbTextAllowed(t *testing.T) {
	g := newGuard(t)
	cases := []string{
		`sc query`,
		`echo del C:\Users\alice\Documents\a.txt`,
		`findstr Remove-Item C:\Users\alice\Documents\log.txt`,
	}
	for _, c := range cases {
		if d := g.CheckCommand(c, `C:\temp`); d.Blocked {
			t.Fatalf("%q 不应误杀: %+v", c, d)
		}
	}
}

// 4. 重定向覆盖符 > 截断受保护文件；>> 追加不按覆盖处理。
func TestRedirectTruncate(t *testing.T) {
	g := newGuard(t)
	if d := g.CheckCommand(`echo hi > C:\Users\alice\Documents\a.txt`, `C:\temp`); !d.Blocked || d.Rule != "redirect_truncate" {
		t.Fatalf("> 覆盖受保护文件应拦截: %+v", d)
	}
	if d := g.CheckCommand(`echo hi >> C:\Users\alice\Documents\a.txt`, `C:\temp`); d.Blocked {
		t.Fatalf(">> 追加不应按覆盖拦截: %+v", d)
	}
	if d := g.CheckCommand(`echo hi > C:\temp\a.txt`, `C:\temp`); d.Blocked {
		t.Fatalf("非保护目录的重定向不应拦截: %+v", d)
	}
}

// 5. -EncodedCommand：解码后命中拦截，正常命令放行，解不出来保守拦截。
func TestEncodedCommand(t *testing.T) {
	g := newGuard(t)

	bad := encodePS(t, `Remove-Item -Recurse -Force C:\Users\alice\Documents\*`)
	if d := g.CheckCommand(`ps: powershell -NoProfile -EncodedCommand `+bad, `C:\temp`); !d.Blocked {
		t.Fatalf("编码后的删除命令应被拦截")
	}

	good := encodePS(t, `Get-Date`)
	if d := g.CheckCommand(`ps: powershell -enc `+good, `C:\temp`); d.Blocked {
		t.Fatalf("编码后的只读命令不应拦截: %+v", d)
	}

	// 有 -enc 参数但没有合法负载 → 保守拦截
	if d := g.CheckCommand(`ps: powershell -enc !!!not-base64!!!`, `C:\temp`); !d.Blocked || d.Rule != "ps_encoded_undecodable" {
		t.Fatalf("无法解码的 -enc 应拦截: %+v", d)
	}
}

// 6. cd/Set-Location 与高危动词同条命令 → 保守拦截。
func TestCwdMixBlocked(t *testing.T) {
	g := newGuard(t)
	for _, c := range []string{
		`cd C:\temp && del *`,
		`Set-Location C:\Temp; Remove-Item *`,
	} {
		if d := g.CheckCommand(c, `C:\Users\alice\Documents`); !d.Blocked || d.Rule != "cmd_cwd_mix" {
			t.Fatalf("%q 应触发 cmd_cwd_mix: %+v", c, d)
		}
	}
}

// 7. 盘符根直接删除。
func TestDriveRootDelete(t *testing.T) {
	g := newGuard(t)
	for _, c := range []string{`del /f /s /q C:\`, `rd /s /q D:\*`} {
		if d := g.CheckCommand(c, `C:\temp`); !d.Blocked || d.Rule != "drive_root_delete" {
			t.Fatalf("%q 应触发 drive_root_delete: %+v", c, d)
		}
	}
}

// 8. 非保护目录的删除照常放行，避免防护过度。
func TestUnprotectedDeleteAllowed(t *testing.T) {
	g := newGuard(t)
	for _, c := range []string{
		`del /q C:\temp\a.txt`,
		`ps: Remove-Item C:\temp\a.txt`,
		`dir C:\Users\alice\Documents`,
		`robocopy C:\a C:\temp\b /mir`,
	} {
		if d := g.CheckCommand(c, `C:\temp`); d.Blocked {
			t.Fatalf("%q 不应拦截: %+v", c, d)
		}
	}
}

// robocopy /mir 的目标落在保护目录要拦。
func TestRobocopyMirrorIntoProtected(t *testing.T) {
	g := newGuard(t)
	if d := g.CheckCommand(`robocopy C:\src C:\Users\alice\Documents /mir`, `C:\temp`); !d.Blocked {
		t.Fatal("robocopy /mir 写入受保护目录应拦截")
	}
}

// 9. 只读硬模式：拼接符与输入输出重定向一律拦，白名单放行，写操作拦。
func TestReadOnlyMetachar(t *testing.T) {
	g := newReadOnly(t)
	if d := g.CheckCommand(`dir & del C:\temp\a.txt`, `C:\temp`); !d.Blocked || d.Rule != "readonly_metachar" {
		t.Fatalf("dir & del 应触发 readonly_metachar: %+v", d)
	}
	if d := g.CheckCommand(`dir C:\temp`, `C:\temp`); d.Blocked {
		t.Fatalf("dir 在白名单里，不应拦截: %+v", d)
	}
	if d := g.CheckCommand(`type a.txt > b.txt`, `C:\temp`); !d.Blocked || d.Rule != "readonly_metachar" {
		t.Fatalf("只读模式重定向应拦截: %+v", d)
	}
	if d := g.CheckCommand(`findstr foo < a.txt`, `C:\temp`); !d.Blocked || d.Rule != "readonly_metachar" {
		t.Fatalf("只读模式输入重定向应拦截: %+v", d)
	}
	if d := g.CheckCommand(`del C:\temp\a.txt`, `C:\temp`); !d.Blocked || d.Rule != "readonly_not_allowlisted" {
		t.Fatalf("只读模式写命令应拦截: %+v", d)
	}
	if d := g.CheckCommand(`ps: Get-ChildItem C:\temp`, `C:\temp`); d.Blocked {
		t.Fatalf("ps: Get-ChildItem 在白名单里: %+v", d)
	}
	if d := g.CheckCommand(`ps: Remove-Item C:\temp\a.txt`, `C:\temp`); !d.Blocked {
		t.Fatalf("只读模式 ps: Remove-Item 应拦截: %+v", d)
	}
}

// 10. 只读模式下脚本直接拒。
func TestReadOnlyBlocksScript(t *testing.T) {
	g := newReadOnly(t)
	if d := g.CheckScript(1, []byte(`Write-Host hi`), `C:\temp`); !d.Blocked || d.Rule != "readonly_script" {
		t.Fatalf("只读模式脚本应拒绝: %+v", d)
	}
}

// 11. 脚本内容预检：普通脚本放行，含删除保护目录的脚本拦截。
func TestScriptScan(t *testing.T) {
	g := newGuard(t)
	if d := g.CheckScript(1, []byte("Get-Date\nWrite-Output hi\n"), `C:\temp`); d.Blocked {
		t.Fatalf("普通脚本不应拦截: %+v", d)
	}
	script := "Remove-Item -Recurse -Force C:\\Users\\alice\\Documents\\proj\n"
	if d := g.CheckScript(1, []byte(script), `C:\temp`); !d.Blocked {
		t.Fatal("含删除保护目录的脚本应拦截")
	}
	if d := g.CheckScript(1, []byte("ri *\n"), `C:\Users\alice\Desktop`); !d.Blocked {
		t.Fatal("cwd 在保护目录时脚本 ri * 应拦截")
	}
}

// 12. 未启用时不拦任何东西。
func TestDisabledGuardAllowsAll(t *testing.T) {
	g := New(Options{Enabled: false, UserProfile: testProfile})
	if d := g.CheckCommand(`del /f /s /q C:\Users\alice\Documents\*`, `C:\temp`); d.Blocked {
		t.Fatalf("关闭防护后不应拦截: %+v", d)
	}
	if g.Mode() != "" {
		t.Fatalf("关闭后 Mode 应为空，实际 %q", g.Mode())
	}
}

func TestDecisionMessageMentionsRule(t *testing.T) {
	g := newGuard(t)
	d := g.CheckCommand(`del C:\Users\alice\Desktop\a.txt`, `C:\temp`)
	msg := d.Message()
	for _, want := range []string{"-2", d.Rule, "受保护"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("拒绝回执缺少 %q: %s", want, msg)
		}
	}
}

func TestQuotedPathWithSpaces(t *testing.T) {
	g := New(Options{Enabled: true, UserProfile: `C:\Users\My Name`})
	cases := []string{
		`del "C:\Users\My Name\Documents\a b.txt"`,
		`del /f /s /q "C:\Users\My Name\Desktop\my file.docx"`,
		`ps: Remove-Item "C:\Users\My Name\Pictures\holiday photo.jpg"`,
		`ps: ri 'C:\Users\My Name\Documents\x y.txt'`,
	}
	for _, c := range cases {
		if d := g.CheckCommand(c, `C:\temp`); !d.Blocked {
			t.Fatalf("%q 应被拦截（带空格的引号路径），实际放行", c)
		}
	}
	if d := g.CheckCommand(`echo "a > b"`, `C:\temp`); d.Blocked {
		t.Fatalf("引号内的 > 不应被当成重定向: %+v", d)
	}
}

func TestPowerShellInvocationWithoutPSPrefix(t *testing.T) {
	g := newGuard(t)
	cases := []string{
		`powershell -c "ri C:\Users\alice\Documents\a.txt"`,
		`powershell.exe -Command Remove-Item C:\Users\alice\Documents\a.txt`,
		`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -c "ri C:\Users\alice\Desktop\x.txt"`,
		`pwsh -c "clc C:\Users\alice\Documents\b.txt"`,
	}
	for _, c := range cases {
		if d := g.CheckCommand(c, `C:\temp`); !d.Blocked {
			t.Fatalf("%q 应被拦截（无 ps: 前缀的 PowerShell 调用）", c)
		}
	}
}

func TestEncodedCommandWithoutPSPrefix(t *testing.T) {
	g := newGuard(t)
	bad := encodePS(t, `Remove-Item -Recurse -Force C:\Users\alice\Documents\*`)
	for _, c := range []string{
		`powershell -enc ` + bad,
		`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -enc ` + bad,
		`pwsh -EncodedCommand ` + bad,
	} {
		if d := g.CheckCommand(c, `C:\temp`); !d.Blocked {
			t.Fatalf("%q 应被拦截（无 ps: 前缀的 -enc）", c)
		}
	}
	if d := g.CheckCommand(`powershell -e !!!not-base64!!!`, `C:\temp`); !d.Blocked || d.Rule != "ps_encoded_undecodable" {
		t.Fatalf("无法解码的 -e 应拦截: %+v", d)
	}
}

func TestReadOnlyPipeAndNewline(t *testing.T) {
	g := newReadOnly(t)
	cases := []string{
		`ps: gci C:\Work | ri C:\Work\a.txt`,
		`echo y | del C:\Work\a.txt`,
		"dir C:\\Work\r\ndel C:\\Work\\a.txt",
		"dir C:\\Work\ndel C:\\Work\\a.txt",
	}
	for _, c := range cases {
		if d := g.CheckCommand(c, `C:\temp`); !d.Blocked || d.Rule != "readonly_metachar" {
			t.Fatalf("%q 应触发 readonly_metachar: %+v", c, d)
		}
	}
}

func TestReadOnlyRouteArpNotAllowlisted(t *testing.T) {
	g := newReadOnly(t)
	for _, c := range []string{`route print`, `arp -d 10.0.0.1`} {
		if d := g.CheckCommand(c, `C:\temp`); !d.Blocked || d.Rule != "readonly_not_allowlisted" {
			t.Fatalf("%q 不应在只读白名单里: %+v", c, d)
		}
	}
}

func TestScriptMultilineSegments(t *testing.T) {
	g := newGuard(t)
	script := "del C:\\Temp\\huge.tmp\r\ntype C:\\Windows\\System32\\cmd.exe\r\n"
	if d := g.CheckScript(1, []byte(script), `C:\temp`); d.Blocked {
		t.Fatalf("第二行只是引用工具路径，不应被当成第一行删除动词的参数: %+v", d)
	}
	bad := "del C:\\Temp\\a.tmp\r\nRemove-Item C:\\Users\\alice\\Documents\\x.txt\r\n"
	if d := g.CheckScript(1, []byte(bad), `C:\temp`); !d.Blocked {
		t.Fatal("脚本里删除受保护目录必须仍被拦截")
	}
}

func TestBareDashENotTreatedAsEncodedInNonPS(t *testing.T) {
	g := newGuard(t)
	cases := []string{
		`procdump -e -ma 1234 C:\Temp\a.dmp`,
		`netstat -e`,
		`pip install -e .`,
		`node -e "console.log(1)"`,
	}
	for _, c := range cases {
		if d := g.CheckCommand(c, `C:\temp`); d.Blocked {
			t.Fatalf("%q 不应被当成 -EncodedCommand: %+v", c, d)
		}
	}
	ro := newReadOnly(t)
	if d := ro.CheckCommand(`netstat -e`, `C:\temp`); d.Blocked {
		t.Fatalf("只读模式下 netstat -e 应放行: %+v", d)
	}
	bad := encodePS(t, `ri C:\Users\alice\Documents\x.txt`)
	if d := g.CheckCommand(`ps: powershell -e `+bad, `C:\temp`); !d.Blocked {
		t.Fatal("ps: 前缀下的 -e 仍应按 EncodedCommand 解码并拦截")
	}
	if d := g.CheckCommand(`tool -enc !!!bad!!!`, `C:\temp`); !d.Blocked || d.Rule != "ps_encoded_undecodable" {
		t.Fatalf("非 PS 命令里的 -enc 仍应保守拦截: %+v", d)
	}
}

func TestDriveRootWildcardDotStar(t *testing.T) {
	g := newGuard(t)
	for _, c := range []string{`del /f /s /q C:\*.*`, `del D:\*.*`} {
		if d := g.CheckCommand(c, `C:\temp`); !d.Blocked || d.Rule != "drive_root_delete" {
			t.Fatalf("%q 应触发 drive_root_delete: %+v", c, d)
		}
	}
}

func TestStripSwitchColonParameter(t *testing.T) {
	g := newGuard(t)
	cases := []string{
		`ps: Remove-Item -LiteralPath:C:\Users\alice\Documents\a.txt`,
		`ps: Remove-Item -Path:C:\Users\alice\Desktop\b.txt -Force`,
	}
	for _, c := range cases {
		if d := g.CheckCommand(c, `C:\temp`); !d.Blocked {
			t.Fatalf("%q 的冒号传参路径应被识别并拦截", c)
		}
	}
	got := stripSwitch([]string{"-Path:C:\\x\\y", "-Force", "/s", "plain"})
	if len(got) != 2 || got[0] != `C:\x\y` || got[1] != "plain" {
		t.Fatalf("stripSwitch 结果不对: %#v", got)
	}
}
