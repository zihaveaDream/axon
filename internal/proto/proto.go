package proto

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

// 消息类型。控制端与 agent 共用。
const (
	MsgCmdReq    byte = 0x01 // 控制端 -> agent：执行命令（UTF-8 正文）
	MsgCmdResp   byte = 0x02 // agent -> 控制端：命令结果
	MsgPullReq   byte = 0x10 // 控制端 -> agent：请求下载远端文件
	MsgFileStart byte = 0x11 // 发送方 -> 接收方：开始传文件（name + size + 可选 sha256）
	MsgFileChunk byte = 0x12 // 发送方 -> 接收方：文件分块
	MsgFileEnd   byte = 0x13 // 发送方 -> 接收方：文件结束
	MsgResumeAck byte = 0x14 // agent -> 控制端：上传时告知已存在的续传偏移(u64)
	MsgResumeReq byte = 0x15 // 控制端 -> agent：下载时告知期望的起始偏移(u64)
	MsgStatus    byte = 0x30 // agent -> 控制端：单条结果（ok + 文本）
	MsgSetCwd    byte = 0x40 // 控制端 -> agent：切换/查询工作目录
	MsgHello     byte = 0x50 // agent -> 控制端：连上后立即发送的环境画像（JSON）
	MsgCtrlHello byte = 0x51 // 控制端 -> agent：控制端身份（JSON），供被控端打印操作人
	MsgPing      byte = 0x60 // 控制端 -> agent：心跳
	MsgPong      byte = 0x61 // agent -> 控制端：心跳应答
	MsgBusy      byte = 0x62 // agent -> 控制端：命令执行中，仍在工作
	MsgRunScript byte = 0x70 // 控制端 -> agent：脚本执行请求
)

const (
	// MaxFrame 单帧上限，超出的命令输出会被截断或落盘。
	MaxFrame = 8 << 20
	// ChunkSize 文件分块大小（256 KiB，兼容任意支持 MaxFrame=8 MiB 的对端）。
	ChunkSize = 256 << 10

	// 脚本解释器标识。
	InterpPowerShell byte = 1
	InterpCmd        byte = 2

	// ExitCommand 控制端要求 agent 退出的指令，agent 侧按字符串识别。
	ExitCommand = "!exit"

	// ioBufSize 帧读写缓冲大小：避免 header + body 拆成两次 TCP 发包。
	ioBufSize = 128 << 10
)

var (
	truncOutNotice = []byte("\n[输出超限，已截断]\n")
	truncErrNotice = []byte("\n[错误输出超限，已截断]\n")
)

// Conn 帧编解码。帧格式：1 字节类型 + 8 字节大端长度 + 正文。
// Send 内部持有写锁并合并帧头与正文写缓冲，避免 TCP_NODELAY 下产生碎片小包。
type Conn struct {
	r   *bufio.Reader
	w   *bufio.Writer
	wMu sync.Mutex
}

func NewConn(rw io.ReadWriter) *Conn {
	return &Conn{
		r: bufio.NewReaderSize(rw, ioBufSize),
		w: bufio.NewWriterSize(rw, ioBufSize),
	}
}

func (c *Conn) Send(typ byte, body []byte) error {
	if len(body) > MaxFrame {
		return fmt.Errorf("帧过大: %d 字节（上限 %d）", len(body), MaxFrame)
	}
	c.wMu.Lock()
	defer c.wMu.Unlock()

	var hdr [9]byte
	hdr[0] = typ
	binary.BigEndian.PutUint64(hdr[1:], uint64(len(body)))
	if _, err := c.w.Write(hdr[:]); err != nil {
		return err
	}
	if len(body) > 0 {
		if _, err := c.w.Write(body); err != nil {
			return err
		}
	}
	return c.w.Flush()
}

func (c *Conn) Recv() (byte, []byte, error) {
	var hdr [9]byte
	if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint64(hdr[1:])
	if n > MaxFrame {
		return 0, nil, fmt.Errorf("对端帧过大: %d 字节", n)
	}
	if n == 0 {
		return hdr[0], nil, nil
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c.r, body); err != nil {
		return 0, nil, err
	}
	return hdr[0], body, nil
}

// ---- 载荷编解码 ----

func PackString(s string) []byte {
	b := []byte(s)
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	copy(out[4:], b)
	return out
}

func UnpackString(b []byte) (string, []byte, error) {
	if len(b) < 4 {
		return "", nil, errors.New("载荷过短")
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(len(b)) < 4+uint64(n) {
		return "", nil, errors.New("载荷长度不符")
	}
	return string(b[4 : 4+n]), b[4+n:], nil
}

func PackU64(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}

func UnpackU64(b []byte) (uint64, error) {
	if len(b) < 8 {
		return 0, errors.New("偏移载荷过短")
	}
	return binary.BigEndian.Uint64(b), nil
}

// PackCmdResp: exit(int32) + out{u32,len} + err{u32,len}
// 严格保证打包后的总帧长不超过 MaxFrame（即使 stdout 与 stderr 同时很大也不会导致 Send 失败断连）。
func PackCmdResp(exit int, out, errOut []byte) []byte {
	const headerOverhead = 12 // exit(4) + outLen(4) + errLen(4)
	budget := MaxFrame - headerOverhead

	if len(out)+len(errOut) > budget {
		// 尽量保留 stderr（至少保留最多 1/4 预算），其余给 stdout。
		errMax := len(errOut)
		if quarter := budget / 4; errMax > quarter && len(out) > budget-quarter {
			errMax = quarter
		} else if errMax > budget {
			errMax = budget
		}
		outMax := budget - errMax
		if len(out) > outMax {
			out = truncateWithNotice(out, outMax, truncOutNotice)
		}
		errMax = budget - len(out)
		if len(errOut) > errMax {
			errOut = truncateWithNotice(errOut, errMax, truncErrNotice)
		}
	}

	buf := make([]byte, headerOverhead+len(out)+len(errOut))
	binary.BigEndian.PutUint32(buf[0:], uint32(int32(exit)))
	p := 4
	binary.BigEndian.PutUint32(buf[p:], uint32(len(out)))
	p += 4
	copy(buf[p:], out)
	p += len(out)
	binary.BigEndian.PutUint32(buf[p:], uint32(len(errOut)))
	p += 4
	copy(buf[p:], errOut)
	return buf
}

func truncateWithNotice(b []byte, limit int, notice []byte) []byte {
	if len(b) <= limit {
		return b
	}
	if limit <= len(notice) {
		return notice[:limit]
	}
	keep := limit - len(notice)
	res := make([]byte, limit)
	copy(res, b[:keep])
	copy(res[keep:], notice)
	return res
}

func UnpackCmdResp(b []byte) (int, []byte, []byte, error) {
	if len(b) < 12 {
		return 0, nil, nil, errors.New("命令响应过短")
	}
	exit := int(int32(binary.BigEndian.Uint32(b[0:])))
	p := 4
	n := uint64(binary.BigEndian.Uint32(b[p:]))
	p += 4
	if uint64(len(b)) < uint64(p)+n+4 {
		return 0, nil, nil, errors.New("命令响应长度不符")
	}
	out := b[p : p+int(n)]
	p += int(n)
	m := uint64(binary.BigEndian.Uint32(b[p:]))
	p += 4
	if uint64(len(b)) < uint64(p)+m {
		return 0, nil, nil, errors.New("命令响应长度不符")
	}
	return exit, out, b[p : p+int(m)], nil
}

// PackFileStart: name{u32,len} + size(u64) + hashFlag(u8) + [sha256 32B]
func PackFileStart(name string, size uint64, sum []byte) []byte {
	nb := PackString(name)
	extra := 0
	hasHash := byte(0)
	if len(sum) == sha256.Size {
		hasHash = 1
		extra = sha256.Size
	}
	out := make([]byte, len(nb)+8+1+extra)
	copy(out, nb)
	binary.BigEndian.PutUint64(out[len(nb):], size)
	out[len(nb)+8] = hasHash
	if hasHash == 1 {
		copy(out[len(nb)+9:], sum)
	}
	return out
}

func UnpackFileStart(b []byte) (string, uint64, []byte, error) {
	name, rest, err := UnpackString(b)
	if err != nil {
		return "", 0, nil, err
	}
	if len(rest) < 9 {
		return "", 0, nil, errors.New("文件头长度不符")
	}
	size := binary.BigEndian.Uint64(rest)
	var sum []byte
	if rest[8] == 1 {
		if len(rest) < 9+sha256.Size {
			return "", 0, nil, errors.New("文件头哈希长度不符")
		}
		sum = rest[9 : 9+sha256.Size]
	}
	return name, size, sum, nil
}

// PackRunScript: interp(u8) + script
func PackRunScript(interp byte, script []byte) []byte {
	out := make([]byte, 1+len(script))
	out[0] = interp
	copy(out[1:], script)
	return out
}

func UnpackRunScript(b []byte) (byte, []byte, error) {
	if len(b) < 1 {
		return 0, nil, errors.New("脚本载荷为空")
	}
	return b[0], b[1:], nil
}

func PackStatus(ok bool, msg string) []byte {
	nb := PackString(msg)
	out := make([]byte, 1+len(nb))
	if ok {
		out[0] = 1
	}
	copy(out[1:], nb)
	return out
}

func UnpackStatus(b []byte) (bool, string, error) {
	if len(b) < 1 {
		return false, "", errors.New("状态载荷为空")
	}
	msg, _, err := UnpackString(b[1:])
	if err != nil {
		return false, "", err
	}
	return b[0] == 1, msg, nil
}

// HashReader 计算流内容的 SHA-256。
func HashReader(r io.Reader) ([]byte, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// FileSHA256 计算本地文件的 SHA-256。
func FileSHA256(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return HashReader(f)
}
