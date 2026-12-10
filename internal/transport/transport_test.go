package transport

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"testing"
)

func TestSecureHandshakeAndBidirectionalIO(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	const secret = "test-shared-secret-2026"
	var (
		cConn, sConn net.Conn
		cErr, sErr   error
		wg           sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		cConn, cErr = WrapClient(cRaw, secret)
	}()
	go func() {
		defer wg.Done()
		sConn, sErr = WrapServer(sRaw, secret)
	}()
	wg.Wait()

	if cErr != nil || sErr != nil {
		t.Fatalf("握手失败: client=%v server=%v", cErr, sErr)
	}

	// 测试跨多条 AEAD 记录的大载荷（> 64 KiB）双向收发
	payload := make([]byte, 200*1024+137)
	if _, err := io.ReadFull(rand.Reader, payload); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 2)
	go func() {
		_, err := cConn.Write(payload)
		errCh <- err
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(sConn, got); err != nil {
		t.Fatalf("服务端读取失败: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("客户端写入失败: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("服务端收到的明文与发送内容不一致")
	}

	reply := []byte("ack-from-server")
	go func() {
		_, err := sConn.Write(reply)
		errCh <- err
	}()
	gotReply := make([]byte, len(reply))
	if _, err := io.ReadFull(cConn, gotReply); err != nil {
		t.Fatalf("客户端读取回包失败: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("服务端写入回包失败: %v", err)
	}
	if !bytes.Equal(gotReply, reply) {
		t.Fatalf("回包不一致: got %q", gotReply)
	}
}

func TestSecureHandshakeRejectsWrongSecret(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	var (
		cErr, sErr error
		wg         sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, cErr = WrapClient(cRaw, "secret-A")
		cRaw.Close()
	}()
	go func() {
		defer wg.Done()
		_, sErr = WrapServer(sRaw, "secret-B")
		sRaw.Close()
	}()
	wg.Wait()

	if cErr == nil && sErr == nil {
		t.Fatal("不同密钥应拒绝握手")
	}
}

func TestEmptySecretPassesThrough(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	cConn, err := WrapClient(cRaw, "")
	if err != nil || cConn != cRaw {
		t.Fatalf("空 secret 应直通原连接: conn=%v err=%v", cConn, err)
	}
	sConn, err := WrapServer(sRaw, "")
	if err != nil || sConn != sRaw {
		t.Fatalf("空 secret 应直通原连接: conn=%v err=%v", sConn, err)
	}
}

func TestAllowList(t *testing.T) {
	al, err := ParseAllowList([]string{"10.0.0.0/8, 192.168.1.5", "::1"})
	if err != nil {
		t.Fatalf("解析白名单失败: %v", err)
	}
	cases := []struct {
		addr string
		want bool
	}{
		{"10.20.30.40:5555", true},
		{"192.168.1.5:1234", true},
		{"192.168.1.6:1234", false},
		{"[::1]:4444", true},
		{"127.0.0.1:4444", false},
	}
	for _, tc := range cases {
		addr, err := net.ResolveTCPAddr("tcp", tc.addr)
		if err != nil {
			t.Fatal(err)
		}
		if got := al.Allow(addr); got != tc.want {
			t.Fatalf("Allow(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}
	if _, err := ParseAllowList([]string{"not-an-ip"}); err == nil {
		t.Fatal("非法 IP 应返回错误")
	}
}

func TestIsLoopbackBind(t *testing.T) {
	for _, tc := range []struct {
		bind string
		want bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"localhost", true},
		{"0.0.0.0", false},
		{"::", false},
		{"10.0.0.1", false},
	} {
		if got := IsLoopbackBind(tc.bind); got != tc.want {
			t.Fatalf("IsLoopbackBind(%q) = %v, want %v", tc.bind, got, tc.want)
		}
	}
}
