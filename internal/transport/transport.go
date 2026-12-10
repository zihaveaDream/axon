// Package transport 提供可选的传输层安全封装（X25519 + HMAC-SHA256 双向认证 + AES-256-GCM）
// 与来源 IP/CIDR 白名单校验。仅依赖 Go 1.20+ 标准库，无第三方依赖。
package transport

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	// HandshakeTimeout 加密握手超时，防止慢速连接或非 axon 客户端长期占坑。
	HandshakeTimeout = 10 * time.Second

	// maxRecordPlaintext 单条 AEAD 记录的明文上限（与 proto.MaxFrame 解耦，允许按块拆分流）。
	maxRecordPlaintext = 64 << 10

	magicHeader = "AXN1"
	nonceSize   = 16
	pubKeySize  = 32
	macSize     = 32
	helloSize   = 4 + nonceSize + pubKeySize // magic(4) + nonce(16) + x25519Pub(32) = 52 bytes
)

var (
	errBadMagic    = errors.New("协议握手头无效（对端可能未启用 -secret 或非 axon 节点）")
	errAuthFailed  = errors.New("PSK 双向认证失败（请确认两端 -secret 一致）")
	errRecordLarge = errors.New("加密记录长度超限")
	errSeqOverflow = errors.New("加密连接序列号耗尽，请重新建立会话")
)

// WrapClient 以客户端角色（主动连接方：connect / agent）在 raw 连接上建立加密通道。
// secret 为空时直接返回原连接，保持与未加密模式和旧版本的线协议兼容。
func WrapClient(raw net.Conn, secret string) (net.Conn, error) {
	if secret == "" {
		return raw, nil
	}
	return handshake(raw, secret, true)
}

// WrapServer 以服务端角色（监听方：listen / bind）在 raw 连接上建立加密通道。
// secret 为空时直接返回原连接。
func WrapServer(raw net.Conn, secret string) (net.Conn, error) {
	if secret == "" {
		return raw, nil
	}
	return handshake(raw, secret, false)
}

// handshake 执行带前向安全的双向认证握手：
//  1. 双方生成临时 X25519 密钥对和 16 字节随机 nonce，交换 Hello。
//  2. 双方计算 ECDH 共享密钥 shared，派生主密钥 master = HMAC-SHA256(secret, shared || transcript)。
//  3. 双方交换并校验各自方向的确认 MAC（clientAuth / serverAuth），防 MITM 与重放。
//  4. 派生两个独立方向的 AES-256-GCM 密钥与 12 字节基 IV，用于后续全双工记录加密。
func handshake(raw net.Conn, secret string, isClient bool) (net.Conn, error) {
	_ = raw.SetDeadline(time.Now().Add(HandshakeTimeout))
	defer func() { _ = raw.SetDeadline(time.Time{}) }()

	curve := ecdh.X25519()
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("生成临时密钥失败: %w", err)
	}
	var localNonce [nonceSize]byte
	if _, err := io.ReadFull(rand.Reader, localNonce[:]); err != nil {
		return nil, fmt.Errorf("生成随机数失败: %w", err)
	}

	var localHello [helloSize]byte
	copy(localHello[0:4], magicHeader)
	copy(localHello[4:4+nonceSize], localNonce[:])
	copy(localHello[4+nonceSize:], priv.PublicKey().Bytes())

	var peerHello [helloSize]byte
	if isClient {
		if err := writeFull(raw, localHello[:]); err != nil {
			return nil, fmt.Errorf("发送握手包失败: %w", err)
		}
		if _, err := io.ReadFull(raw, peerHello[:]); err != nil {
			return nil, fmt.Errorf("读取对端握手包失败: %w", err)
		}
	} else {
		if _, err := io.ReadFull(raw, peerHello[:]); err != nil {
			return nil, fmt.Errorf("读取对端握手包失败: %w", err)
		}
		if string(peerHello[0:4]) != magicHeader {
			return nil, errBadMagic
		}
		if err := writeFull(raw, localHello[:]); err != nil {
			return nil, fmt.Errorf("发送握手包失败: %w", err)
		}
	}

	if string(peerHello[0:4]) != magicHeader {
		return nil, errBadMagic
	}
	peerPub, err := curve.NewPublicKey(peerHello[4+nonceSize:])
	if err != nil {
		return nil, fmt.Errorf("对端公钥无效: %w", err)
	}
	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, fmt.Errorf("密钥协商失败: %w", err)
	}

	// 统一按 clientHello || serverHello 拼接握手摘要，保证两端视角完全一致。
	var clientHello, serverHello []byte
	if isClient {
		clientHello, serverHello = localHello[:], peerHello[:]
	} else {
		clientHello, serverHello = peerHello[:], localHello[:]
	}

	transcriptHash := sha256.New()
	transcriptHash.Write(clientHello)
	transcriptHash.Write(serverHello)
	transcript := transcriptHash.Sum(nil)

	master := deriveHMAC([]byte(secret), shared, transcript, "axon-v1-master")
	clientAuth := deriveHMAC(master, transcript, nil, "axon-v1-client-auth")
	serverAuth := deriveHMAC(master, transcript, nil, "axon-v1-server-auth")

	var peerAuth [macSize]byte
	if isClient {
		if err := writeFull(raw, clientAuth); err != nil {
			return nil, fmt.Errorf("发送认证标签失败: %w", err)
		}
		if _, err := io.ReadFull(raw, peerAuth[:]); err != nil {
			return nil, fmt.Errorf("读取服务端认证标签失败: %w", err)
		}
		if !hmac.Equal(peerAuth[:], serverAuth) {
			return nil, errAuthFailed
		}
	} else {
		if _, err := io.ReadFull(raw, peerAuth[:]); err != nil {
			return nil, fmt.Errorf("读取客户端认证标签失败: %w", err)
		}
		if !hmac.Equal(peerAuth[:], clientAuth) {
			return nil, errAuthFailed
		}
		if err := writeFull(raw, serverAuth); err != nil {
			return nil, fmt.Errorf("发送认证标签失败: %w", err)
		}
	}

	c2sKey := deriveHMAC(master, transcript, nil, "axon-v1-c2s-key")
	s2cKey := deriveHMAC(master, transcript, nil, "axon-v1-s2c-key")
	c2sIV := deriveHMAC(master, transcript, nil, "axon-v1-c2s-iv")[:12]
	s2cIV := deriveHMAC(master, transcript, nil, "axon-v1-s2c-iv")[:12]

	var writeKey, readKey, writeIV, readIV []byte
	if isClient {
		writeKey, readKey = c2sKey, s2cKey
		writeIV, readIV = c2sIV, s2cIV
	} else {
		writeKey, readKey = s2cKey, c2sKey
		writeIV, readIV = s2cIV, c2sIV
	}

	wAEAD, err := newGCM(writeKey)
	if err != nil {
		return nil, err
	}
	rAEAD, err := newGCM(readKey)
	if err != nil {
		return nil, err
	}

	sc := &secureConn{
		Conn:  raw,
		wAEAD: wAEAD,
		rAEAD: rAEAD,
	}
	copy(sc.wIV[:], writeIV)
	copy(sc.rIV[:], readIV)
	return sc, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func deriveHMAC(key, part1, part2 []byte, label string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(label))
	mac.Write([]byte{0})
	mac.Write(part1)
	if len(part2) > 0 {
		mac.Write(part2)
	}
	return mac.Sum(nil)
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// secureConn 基于 AES-256-GCM 的流式加密连接，实现 net.Conn。
// 记录格式：4 字节大端密文长度 + AES-256-GCM 密文（含 16 字节认证标签）。
// 读写使用独立互斥锁，支持全双工并发读写。
type secureConn struct {
	net.Conn

	wMu   sync.Mutex
	wAEAD cipher.AEAD
	wIV   [12]byte
	wSeq  uint64
	wBuf  []byte

	rMu   sync.Mutex
	rAEAD cipher.AEAD
	rIV   [12]byte
	rSeq  uint64
	rBuf  []byte // 解密后的未消费明文切片
	rRaw  []byte // 复用密文读缓冲
}

func (c *secureConn) makeNonce(base [12]byte, seq uint64) [12]byte {
	var nonce [12]byte
	copy(nonce[:], base[:])
	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], seq)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= seqBytes[i]
	}
	return nonce
}

func (c *secureConn) Write(p []byte) (int, error) {
	c.wMu.Lock()
	defer c.wMu.Unlock()

	total := 0
	for len(p) > 0 {
		if c.wSeq == ^uint64(0) {
			return total, errSeqOverflow
		}
		chunk := p
		if len(chunk) > maxRecordPlaintext {
			chunk = p[:maxRecordPlaintext]
		}
		nonce := c.makeNonce(c.wIV, c.wSeq)
		var aad [8]byte
		binary.BigEndian.PutUint64(aad[:], c.wSeq)

		ctLen := len(chunk) + c.wAEAD.Overhead()
		need := 4 + ctLen
		if cap(c.wBuf) < need {
			c.wBuf = make([]byte, need)
		}
		frame := c.wBuf[:4]
		binary.BigEndian.PutUint32(frame, uint32(ctLen))
		frame = c.wAEAD.Seal(frame, nonce[:], chunk, aad[:])

		if err := writeFull(c.Conn, frame); err != nil {
			return total, err
		}
		c.wSeq++
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *secureConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.rMu.Lock()
	defer c.rMu.Unlock()

	for len(c.rBuf) == 0 {
		if c.rSeq == ^uint64(0) {
			return 0, errSeqOverflow
		}
		var lenHdr [4]byte
		if _, err := io.ReadFull(c.Conn, lenHdr[:]); err != nil {
			return 0, err
		}
		ctLen := int(binary.BigEndian.Uint32(lenHdr[:]))
		maxCT := maxRecordPlaintext + c.rAEAD.Overhead()
		if ctLen < c.rAEAD.Overhead() || ctLen > maxCT {
			return 0, errRecordLarge
		}
		if cap(c.rRaw) < ctLen {
			c.rRaw = make([]byte, ctLen)
		}
		ct := c.rRaw[:ctLen]
		if _, err := io.ReadFull(c.Conn, ct); err != nil {
			return 0, err
		}
		nonce := c.makeNonce(c.rIV, c.rSeq)
		var aad [8]byte
		binary.BigEndian.PutUint64(aad[:], c.rSeq)
		plain, err := c.rAEAD.Open(c.rBuf[:0], nonce[:], ct, aad[:])
		if err != nil {
			return 0, fmt.Errorf("加密数据校验失败: %w", err)
		}
		c.rSeq++
		c.rBuf = plain
	}

	n := copy(p, c.rBuf)
	c.rBuf = c.rBuf[n:]
	return n, nil
}

// ---- 来源 IP / CIDR 白名单 ----

// AllowList 控制监听侧允许连入的来源 IP 或 CIDR 列表。
// 列表为空表示不限制来源。
type AllowList struct {
	prefixes []netip.Prefix
}

// ParseAllowList 解析一组 IP 或 CIDR 字符串（支持逗号分隔或重复传入）。
func ParseAllowList(entries []string) (*AllowList, error) {
	al := &AllowList{}
	for _, raw := range entries {
		for _, item := range strings.Split(raw, ",") {
			s := strings.TrimSpace(item)
			if s == "" {
				continue
			}
			if strings.Contains(s, "/") {
				p, err := netip.ParsePrefix(s)
				if err != nil {
					return nil, fmt.Errorf("无效 CIDR %q: %w", s, err)
				}
				al.prefixes = append(al.prefixes, p.Masked())
				continue
			}
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("无效 IP %q: %w", s, err)
			}
			addr = addr.Unmap()
			al.prefixes = append(al.prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return al, nil
}

// Empty 是否未配置任何白名单规则。
func (a *AllowList) Empty() bool {
	return a == nil || len(a.prefixes) == 0
}

// Allow 判断对端地址是否命中白名单。未配置规则时全部放行。
func (a *AllowList) Allow(remote net.Addr) bool {
	if a.Empty() {
		return true
	}
	if remote == nil {
		return false
	}
	host := remote.String()
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range a.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// IsLoopbackBind 判断监听地址是否仅限本机回环。
func IsLoopbackBind(bind string) bool {
	b := strings.TrimSpace(bind)
	if strings.EqualFold(b, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(b)
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}
