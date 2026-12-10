//go:build windows

package winutil

import (
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestEscapeArg(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"", `""`},
		{"simple", "simple"},
		{"hello world", `"hello world"`},
		{`a "b" c`, `"a \"b\" c"`},
		{`C:\Program Files\`, `"C:\Program Files\\"`},
		{`foo\"bar`, `"foo\\\"bar"`},
	}
	for _, tc := range cases {
		if got := EscapeArg(tc.in); got != tc.want {
			t.Fatalf("EscapeArg(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDecodeToUTF8UTF16BOM(t *testing.T) {
	// UTF-16LE BOM + "OK"
	raw := []byte{0xFF, 0xFE, 'O', 0x00, 'K', 0x00}
	if got := string(DecodeToUTF8(raw)); got != "OK" {
		t.Fatalf("UTF-16LE 解码失败: got %q", got)
	}
	// UTF-16BE BOM + "OK"
	rawBE := []byte{0xFE, 0xFF, 0x00, 'O', 0x00, 'K'}
	if got := string(DecodeToUTF8(rawBE)); got != "OK" {
		t.Fatalf("UTF-16BE 解码失败: got %q", got)
	}
}

func TestOSInfoAndBootTime(t *testing.T) {
	name, build := OSInfo()
	if !strings.HasPrefix(name, "Windows") || strings.Count(build, ".") != 2 {
		t.Fatalf("OSInfo 异常: name=%q build=%q", name, build)
	}
	if bt := BootTime(); bt == "" {
		t.Fatal("BootTime 不应为空")
	}
}

func TestProcessJobKillsTree(t *testing.T) {
	job, err := NewKillOnCloseJob()
	if err != nil {
		t.Fatalf("创建 Job Object 失败: %v", err)
	}
	defer job.Close()

	cmd := exec.Command(Comspec(), "/C", "ping -n 30 127.0.0.1 >nul")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动子进程失败: %v", err)
	}
	if err := job.AssignPID(cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("绑定 Job 失败: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	time.Sleep(150 * time.Millisecond)
	job.Terminate(1)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Job Terminate 后进程树未及时退出")
	}
}
