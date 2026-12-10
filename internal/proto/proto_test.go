package proto

import (
	"bytes"
	"crypto/sha256"
	"net"
	"testing"
)

func TestConnSendRecvRoundTrip(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	ca, cb := NewConn(a), NewConn(b)
	errCh := make(chan error, 1)
	go func() {
		if err := ca.Send(MsgCmdReq, []byte("whoami")); err != nil {
			errCh <- err
			return
		}
		errCh <- ca.Send(MsgPing, nil)
	}()

	typ, body, err := cb.Recv()
	if err != nil || typ != MsgCmdReq || string(body) != "whoami" {
		t.Fatalf("首次帧不对: typ=0x%02X body=%q err=%v", typ, string(body), err)
	}
	typ, body, err = cb.Recv()
	if err != nil || typ != MsgPing || len(body) != 0 {
		t.Fatalf("空帧不对: typ=0x%02X len=%d err=%v", typ, len(body), err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("发送失败: %v", err)
	}
}

func TestPackCmdRespStaysWithinMaxFrame(t *testing.T) {
	bigOut := bytes.Repeat([]byte("A"), MaxFrame)
	bigErr := bytes.Repeat([]byte("E"), MaxFrame)
	packed := PackCmdResp(7, bigOut, bigErr)
	if len(packed) > MaxFrame {
		t.Fatalf("打包后总长度 %d 超过 MaxFrame %d", len(packed), MaxFrame)
	}
	exit, out, errOut, err := UnpackCmdResp(packed)
	if err != nil {
		t.Fatalf("解包失败: %v", err)
	}
	if exit != 7 {
		t.Fatalf("exit = %d, want 7", exit)
	}
	if !bytes.Contains(out, []byte("截断")) || !bytes.Contains(errOut, []byte("截断")) {
		t.Fatalf("超限输出应带截断提示")
	}
}

func TestPackFileStartWithAndWithoutHash(t *testing.T) {
	sum := sha256.Sum256([]byte("hello"))
	raw := PackFileStart("test.bin", 12345, sum[:])
	name, size, gotSum, err := UnpackFileStart(raw)
	if err != nil || name != "test.bin" || size != 12345 || !bytes.Equal(gotSum, sum[:]) {
		t.Fatalf("带哈希解包失败: name=%q size=%d sumLen=%d err=%v", name, size, len(gotSum), err)
	}

	raw2 := PackFileStart("plain.txt", 99, nil)
	name2, size2, gotSum2, err := UnpackFileStart(raw2)
	if err != nil || name2 != "plain.txt" || size2 != 99 || gotSum2 != nil {
		t.Fatalf("无哈希解包失败: name=%q size=%d sum=%v err=%v", name2, size2, gotSum2, err)
	}
}

func TestPackStatusAndRunScript(t *testing.T) {
	ok, msg, err := UnpackStatus(PackStatus(true, "done"))
	if err != nil || !ok || msg != "done" {
		t.Fatalf("Status 解包不对: ok=%v msg=%q err=%v", ok, msg, err)
	}
	interp, script, err := UnpackRunScript(PackRunScript(InterpPowerShell, []byte("Get-Date")))
	if err != nil || interp != InterpPowerShell || string(script) != "Get-Date" {
		t.Fatalf("RunScript 解包不对: interp=%d script=%q err=%v", interp, string(script), err)
	}
}
