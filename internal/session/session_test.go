package session

import (
	"bytes"
	"crypto/sha256"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"axon/internal/hello"
	"axon/internal/proto"
)

func TestCleanRemoteBaseName(t *testing.T) {
	okCases := map[string]string{
		`C:\Users\alice\report.txt`: "report.txt",
		`/var/log/syslog`:           "syslog",
		`simple.bin`:                "simple.bin",
		`dir\sub\file.log\`:         "file.log",
	}
	for in, want := range okCases {
		got, err := cleanRemoteBaseName(in)
		if err != nil || got != want {
			t.Fatalf("cleanRemoteBaseName(%q) = %q, %v; want %q", in, got, err, want)
		}
	}

	badCases := []string{"", ".", "..", `C:\foo\..`, `/a/b/.`, "C:", "bad\x00name"}
	for _, in := range badCases {
		if got, err := cleanRemoteBaseName(in); err == nil {
			t.Fatalf("cleanRemoteBaseName(%q) 应拒绝，实际返回 %q", in, got)
		}
	}
}

func TestSessionCmdSkipsBusyAndUpdatesLastUsed(t *testing.T) {
	cSide, aSide := net.Pipe()
	defer cSide.Close()
	defer aSide.Close()

	go func() {
		ac := proto.NewConn(aSide)
		hb, _ := (&hello.HelloInfo{Host: "node-1", User: "alice", Domain: "CORP", Cwd: `C:\Work`, AgentVer: "0.4.0"}).Marshal()
		_ = ac.Send(proto.MsgHello, hb)

		typ, body, err := ac.Recv()
		if err != nil || typ != proto.MsgCmdReq || string(body) != "whoami" {
			return
		}
		_ = ac.Send(proto.MsgBusy, nil)
		_ = ac.Send(proto.MsgBusy, nil)
		_ = ac.Send(proto.MsgCmdResp, proto.PackCmdResp(0, []byte("CORP\\alice\n"), nil))
	}()

	s := New(1, cSide, 5*time.Second, false)
	if !s.HelloKnown || s.Hello.Host != "node-1" || s.GetCwd() != `C:\Work` {
		t.Fatalf("Hello 解析异常: known=%v hello=%+v cwd=%q", s.HelloKnown, s.Hello, s.GetCwd())
	}
	res, err := s.Cmd("whoami")
	if err != nil || res.Exit != 0 || string(res.Out) != "CORP\\alice\n" {
		t.Fatalf("Cmd 结果不对: res=%+v err=%v", res, err)
	}
}

func TestSessionDownloadInlineSHA256AndTruncationCheck(t *testing.T) {
	content := bytes.Repeat([]byte("axon-download-payload-"), 2048)
	sum := sha256.Sum256(content)

	cSide, aSide := net.Pipe()
	defer cSide.Close()
	defer aSide.Close()

	go func() {
		ac := proto.NewConn(aSide)
		hb, _ := (&hello.HelloInfo{Host: "node-1", User: "alice", Cwd: `C:\Work`, AgentVer: "0.4.0"}).Marshal()
		_ = ac.Send(proto.MsgHello, hb)

		// 第 1 次下载：正常带 SHA-256
		typ, _, err := ac.Recv()
		if err != nil || typ != proto.MsgPullReq {
			return
		}
		_ = ac.Send(proto.MsgFileStart, proto.PackFileStart(`C:\Work\sample.dat`, uint64(len(content)), sum[:]))
		_, _, _ = ac.Recv() // MsgResumeReq
		_ = ac.Send(proto.MsgFileChunk, content[:1024])
		_ = ac.Send(proto.MsgFileChunk, content[1024:])
		_ = ac.Send(proto.MsgFileEnd, nil)

		// 第 2 次下载：故意截断，验证不会静默落盘
		typ, _, err = ac.Recv()
		if err != nil || typ != proto.MsgPullReq {
			return
		}
		_ = ac.Send(proto.MsgFileStart, proto.PackFileStart(`C:\Work\short.dat`, uint64(len(content)), nil))
		_, _, _ = ac.Recv() // MsgResumeReq
		_ = ac.Send(proto.MsgFileChunk, content[:100])
		_ = ac.Send(proto.MsgFileEnd, nil)
	}()

	s := New(1, cSide, 5*time.Second, true)
	outDir := t.TempDir()

	if _, err := s.Download(`C:\Work\sample.dat`, outDir, false); err != nil {
		t.Fatalf("正常下载失败: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(outDir, "sample.dat"))
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("下载内容不匹配: len=%d err=%v", len(got), err)
	}

	if _, err := s.Download(`C:\Work\short.dat`, outDir, false); err == nil {
		t.Fatal("截断的下载必须报错")
	}
	if _, err := os.Stat(filepath.Join(outDir, "short.dat")); !os.IsNotExist(err) {
		t.Fatal("截断的下载不应改名为最终文件")
	}
}
