//go:build windows

package agent

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"axon/internal/guard"
	"axon/internal/session"
	"axon/internal/trace"
	"axon/internal/transport"
)

var fixedNow = time.Date(2026, 12, 3, 20, 15, 0, 0, time.Local)

// 上传覆盖前必须把原文件改名备份，且备份名带 YYYYMMDDHHMMSS。
func TestBackupIfExistsRenamesOriginal(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "report.docx")
	if err := os.WriteFile(dest, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}

	bak, err := backupIfExists(dest, fixedNow)
	if err != nil {
		t.Fatalf("备份失败: %v", err)
	}
	want := dest + ".bak.20261203201500"
	if bak != want {
		t.Fatalf("备份路径 = %q，期望 %q", bak, want)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("原文件应已被改名移走，而不是继续留在原位被覆盖")
	}
	data, err := os.ReadFile(bak)
	if err != nil || strings.TrimSpace(string(data)) != "old" {
		t.Fatalf("备份内容不正确: %q, err=%v", string(data), err)
	}
}

// 目标不存在时不做任何动作（不产生多余的 .bak）。
func TestBackupIfExistsNoop(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "new.txt")
	bak, err := backupIfExists(dest, fixedNow)
	if err != nil {
		t.Fatalf("不应报错: %v", err)
	}
	if bak != "" {
		t.Fatalf("目标不存在时不应备份，实际 %q", bak)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("不应产生任何文件，实际 %d 个", len(entries))
	}
}

// 同名备份已存在时不能覆盖旧备份，要自动换名（Windows 上 os.Rename 会直接替换目标）。
func TestBackupIfExistsAvoidsOverwritingPreviousBackup(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(dest, []byte("current"), 0o644); err != nil {
		t.Fatal(err)
	}
	prev := dest + ".bak.20261203201500"
	if err := os.WriteFile(prev, []byte("older-backup"), 0o644); err != nil {
		t.Fatal(err)
	}

	bak, err := backupIfExists(dest, fixedNow)
	if err != nil {
		t.Fatalf("应自动换名而不是报错: %v", err)
	}
	want := dest + ".bak.20261203201500-1"
	if bak != want {
		t.Fatalf("备份路径 = %q，期望 %q", bak, want)
	}
	data, err := os.ReadFile(prev)
	if err != nil || string(data) != "older-backup" {
		t.Fatalf("旧备份被覆盖了: %q, err=%v", string(data), err)
	}
}

// 所有候选备份名都占满时必须报错，且原文件保持原位（调用方据此拒收）。
func TestBackupIfExistsFailsWhenAllNamesTaken(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "locked.txt")
	if err := os.WriteFile(dest, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	base := dest + ".bak.20261203201500"
	for i := 0; i < 10; i++ {
		name := base
		if i > 0 {
			name = base + "-" + string(rune('0'+i))
		}
		if err := os.WriteFile(name, []byte("hold"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := backupIfExists(dest, fixedNow); err == nil {
		t.Fatal("备份名全部被占用时应返回错误")
	}
	if _, err := os.Stat(dest); err != nil {
		t.Fatal("备份失败时原文件必须保持原位")
	}
}

// 上传成功回执必须把备份信息带上，否则控制端看不到“已经备份过原文件”。
func TestSuccessMessageIncludesBackupNote(t *testing.T) {
	msg := successMessage(`C:\keep.txt`, 22, "原文件已备份为 keep.txt.bak.20261203201500")
	for _, want := range []string{"已保存 C:\\keep.txt", "22 字节", "已备份为 keep.txt.bak.20261203201500"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("回执缺少 %q: %s", want, msg)
		}
	}
	if got := successMessage(`C:\a.txt`, 1, ""); got != `已保存 C:\a.txt（1 字节）` {
		t.Fatalf("无附加信息时回执不对: %s", got)
	}
}

func TestSpillCollectorSpillsToDisk(t *testing.T) {
	sc := newSpillCollector(64)
	w := sc.stdoutWriter()
	payload := bytes.Repeat([]byte("0123456789abcdef"), 16) // 256 bytes > 64
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	spilled, path, total, _, _ := sc.finish()
	if !spilled || path == "" || total != int64(len(payload)) {
		t.Fatalf("应触发落盘: spilled=%v path=%q total=%d", spilled, path, total)
	}
	defer os.Remove(path)

	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("落盘文件内容不匹配: len=%d err=%v", len(got), err)
	}
}

// 端到端内存管道测试（不占用真实端口）：加密通道 + 命令执行 + 防护拦截 + 带校验上传/备份/下载。
func TestEndToEndEncryptedSessionOverPipe(t *testing.T) {
	workDir := t.TempDir()
	protectDir := filepath.Join(workDir, "protected")
	if err := os.MkdirAll(protectDir, 0o755); err != nil {
		t.Fatal(err)
	}

	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	const secret = "e2e-pipe-secret"
	var (
		cConn, sConn net.Conn
		cErr, sErr   error
		wg           sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		cConn, cErr = transport.WrapClient(cRaw, secret)
	}()
	go func() {
		defer wg.Done()
		sConn, sErr = transport.WrapServer(sRaw, secret)
	}()
	wg.Wait()
	if cErr != nil || sErr != nil {
		t.Fatalf("加密握手失败: client=%v server=%v", cErr, sErr)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tr, _ := trace.New(trace.Options{Console: false, LogPath: "off"})
	st := &state{
		cwd:       workDir,
		checksum:  true,
		version:   "0.4.0",
		maxOutput: 4 << 20,
		guard: guard.New(guard.Options{
			Enabled:      true,
			ExtraProtect: []string{protectDir},
			UserProfile:  `C:\Users\alice`,
		}),
	}

	agentDone := make(chan error, 1)
	go func() {
		agentDone <- agentServeConn(ctx, sConn, st, tr, 1, "pipe-client")
	}()

	sess := session.New(1, cConn, 10*time.Second, true)
	if !sess.HelloKnown || sess.Hello.AgentVer != "0.4.0" {
		t.Fatalf("未收到合法 Hello: known=%v hello=%+v", sess.HelloKnown, sess.Hello)
	}

	// 1. 普通命令执行
	res, err := sess.Cmd("echo axon-ok")
	if err != nil || res.Exit != 0 || !strings.Contains(string(res.Out), "axon-ok") {
		t.Fatalf("echo 命令异常: res=%+v err=%v", res, err)
	}

	// 2. 防护拦截命中保护目录
	blocked, err := sess.Cmd(`del "` + filepath.Join(protectDir, "keep.txt") + `"`)
	if err != nil || blocked.Exit != guard.ExitBlocked {
		t.Fatalf("命中保护目录应返回退出码 %d: res=%+v err=%v", guard.ExitBlocked, blocked, err)
	}

	// 3. 上传 + 二次覆盖自动备份 + 下载回校验
	srcFile := filepath.Join(t.TempDir(), "data.bin")
	v1 := bytes.Repeat([]byte("version-one-"), 512)
	v2 := bytes.Repeat([]byte("version-two-"), 512)
	if err := os.WriteFile(srcFile, v1, 0o644); err != nil {
		t.Fatal(err)
	}
	remotePath := filepath.Join(workDir, "uploaded.bin")
	if _, err := sess.Upload(srcFile, remotePath, false); err != nil {
		t.Fatalf("首次上传失败: %v", err)
	}
	if err := os.WriteFile(srcFile, v2, 0o644); err != nil {
		t.Fatal(err)
	}
	msg, err := sess.Upload(srcFile, remotePath, false)
	if err != nil || !strings.Contains(msg, "已备份为") {
		t.Fatalf("覆盖上传应提示已备份: msg=%q err=%v", msg, err)
	}

	dlDir := t.TempDir()
	if _, err := sess.Download(remotePath, dlDir, false); err != nil {
		t.Fatalf("下载失败: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dlDir, "uploaded.bin"))
	if err != nil || !bytes.Equal(got, v2) {
		t.Fatalf("下载文件内容不一致: len=%d err=%v", len(got), err)
	}

	// 4. 优雅退出
	if _, err := sess.Cmd("!exit"); err != nil {
		t.Fatalf("!exit 失败: %v", err)
	}
	sess.Close()

	select {
	case <-agentDone:
	case <-time.After(3 * time.Second):
		t.Fatal("agent 会话未在 !exit 后退出")
	}
}
