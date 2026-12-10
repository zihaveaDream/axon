package trace

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixedClock() func() time.Time {
	return func() time.Time { return time.Date(2026, 12, 3, 20, 11, 9, 0, time.Local) }
}

func TestCmdRendersPrettyBlock(t *testing.T) {
	var buf bytes.Buffer
	tr, err := New(Options{Console: true, Preview: 2, LogPath: "off", Out: &buf, Now: fixedClock()})
	if err != nil {
		t.Fatal(err)
	}
	tr.SessionOpen(1, "10.0.0.5:52344", "0.4.0", "workstation-01")
	tr.CtrlIdentity(1, "alice@ctrl-host", "ctrl-host", "0.4.0")
	tr.Cmd(1, "whoami", 0, []byte("workstation-01\\alice\r\nsecond\nthird\n"), nil, 12*time.Millisecond)
	tr.SessionClose(1, "收到 !exit")

	out := buf.String()
	for _, want := range []string{
		"┌─ 会话 #1",
		"操作人 alice@ctrl-host",
		"CMD #1",
		"$ whoami",
		"workstation-01\\alice",
		"second",
		"还有 1 行",
		"会话结束（收到 !exit）",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("输出缺少 %q，实际：\n%s", want, out)
		}
	}
	// 第二行输出被 -trace-output 2 截断，第三行不应出现
	if strings.Contains(out, "third") {
		t.Fatalf("超出 -trace-output 的行不应打印：\n%s", out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Fatalf("Color=false 时不应带 ANSI 转义")
	}
}

func TestConsolefPreservesPercentSpecifiers(t *testing.T) {
	var buf bytes.Buffer
	tr, _ := New(Options{Console: true, Preview: 5, LogPath: "off", Color: false, Out: &buf, Now: fixedClock()})
	tr.Cmd(1, `echo %PATH% 100%s`, 0, []byte("value=%d%x%s\n"), nil, time.Millisecond)

	out := buf.String()
	if strings.Contains(out, "%!(") {
		t.Fatalf("consolef 不应把命令或输出中的百分号当格式化占位符：\n%s", out)
	}
	if !strings.Contains(out, "echo %PATH% 100%s") || !strings.Contains(out, "value=%d%x%s") {
		t.Fatalf("原始百分号内容应完整保留：\n%s", out)
	}
}

func TestColorResetPresent(t *testing.T) {
	var buf bytes.Buffer
	tr, _ := New(Options{Console: true, Preview: 2, LogPath: "off", Color: true, Out: &buf, Now: fixedClock()})
	tr.CtrlIdentity(1, "alice@ctrl-host", "ctrl-host", "0.4.0")
	tr.Cwd(1, `C:\`, `C:\bad`, false, "not found")

	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if strings.Contains(line, "\x1b[") && !strings.HasSuffix(line, ansiReset) {
			t.Fatalf("彩色输出行未以 ansiReset 结尾: %q", line)
		}
	}
}

func TestPreviewZeroKeepsBytesOnly(t *testing.T) {
	var buf bytes.Buffer
	tr, _ := New(Options{Console: true, Preview: 0, LogPath: "off", Out: &buf, Now: fixedClock()})
	tr.Cmd(1, "dir", 1, []byte("a\nb\n"), []byte("boom\n"), 3*time.Millisecond)

	out := buf.String()
	if !strings.Contains(out, "exit 1") {
		t.Fatalf("应打印退出码：%s", out)
	}
	if !strings.Contains(out, "4 B") {
		t.Fatalf("应打印输出字节数：%s", out)
	}
	if strings.Contains(out, "boom") {
		t.Fatalf("Preview=0 时不应回显输出内容：%s", out)
	}
}

func TestJSONLRecordsEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trace.jsonl")
	tr, err := New(Options{Console: false, Preview: 5, LogPath: path, Now: fixedClock()})
	if err != nil {
		t.Fatal(err)
	}
	tr.SessionOpen(1, "10.0.0.5:1", "0.4.0", "workstation-01")
	tr.CtrlIdentity(1, "alice@ctrl-host", "ctrl-host", "0.4.0")
	tr.Cmd(1, "whoami", 0, []byte("workstation-01\\alice\n"), nil, 7*time.Millisecond)
	tr.Upload(1, `C:\probe.ps1`, 1024, 0, time.Millisecond, true, "")
	tr.Download(1, `C:\hosts`, 824, time.Millisecond, true, "")
	tr.Cwd(1, `C:\`, `C:\Windows`, true, "")
	tr.Heartbeat(1)
	tr.SessionClose(1, "收到 !exit")
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 7 {
		t.Fatalf("事件数应为 7，实际 %d：\n%s", len(lines), data)
	}
	var cmd map[string]any
	if err := json.Unmarshal([]byte(lines[2]), &cmd); err != nil {
		t.Fatal(err)
	}
	if cmd["ev"] != "cmd" || cmd["line"] != "whoami" || cmd["exit"].(float64) != 0 {
		t.Fatalf("cmd 事件字段不对：%v", cmd)
	}
	if cmd["preview"] != `workstation-01\alice` {
		t.Fatalf("preview 应为单行输出，实际 %q", cmd["preview"])
	}
	var closeEv map[string]any
	if err := json.Unmarshal([]byte(lines[6]), &closeEv); err != nil {
		t.Fatal(err)
	}
	if closeEv["ev"] != "session_close" || closeEv["heartbeats"].(float64) != 1 {
		t.Fatalf("session_close 汇总不对：%v", closeEv)
	}
}

func TestPreviewLinesMarksStderr(t *testing.T) {
	got := previewLines([]byte("ok\n"), []byte("bad\n"), 5)
	if len(got) != 2 || got[0] != "ok" || got[1] != "! bad" {
		t.Fatalf("preview 结果不对：%#v", got)
	}
}

func TestCountLines(t *testing.T) {
	cases := []struct {
		in   string
		want int
	}{
		{"", 0},
		{"one", 1},
		{"one\n", 1},
		{"a\nb\n", 2},
		{"a\r\nb\r\nc", 3},
	}
	for _, tc := range cases {
		if got := countLines([]byte(tc.in)); got != tc.want {
			t.Fatalf("countLines(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}
