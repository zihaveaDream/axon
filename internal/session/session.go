package session

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"axon/internal/hello"
	"axon/internal/progress"
	"axon/internal/proto"
)

var errSessionDead = errors.New("会话已断开")

const fileIOBufSize = 256 << 10

type CmdResult struct {
	Exit int
	Out  []byte
	Err  []byte
}

// Session 一个 agent 连接。所有请求-应答在 mu 下串行，保证同一会话不被交叉写入。
type Session struct {
	ID    int
	Peer  string
	Hello *hello.HelloInfo
	// HelloKnown 表示对端确实上报了环境画像。旧版本 agent 不发 JSON，
	// 或者根本没发 hello 时，Hello 里是占位值，不能拿来做判断。
	HelloKnown bool

	cwdMu sync.RWMutex
	cwd   string

	conn net.Conn
	c    *proto.Conn
	mu   sync.Mutex
	dead atomic.Bool

	lastUsedNano atomic.Int64
	readTimeout  time.Duration
	checksum     bool
}

func New(id int, conn net.Conn, readTimeout time.Duration, checksum bool) *Session {
	s := &Session{
		ID:          id,
		Peer:        conn.RemoteAddr().String(),
		conn:        conn,
		c:           proto.NewConn(conn),
		readTimeout: readTimeout,
		checksum:    checksum,
		cwd:         "?",
	}
	s.lastUsedNano.Store(time.Now().UnixNano())
	s.Hello = &hello.HelloInfo{Host: "?", User: "?", Cwd: "?"}

	// agent 连上后立即报环境画像；3 秒内没收到就按未知处理，不影响后续命令。
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if typ, body, err := s.c.Recv(); err == nil && typ == proto.MsgHello {
		if h, herr := hello.Unmarshal(body); herr == nil && h.Host != "" {
			s.Hello = h
			s.HelloKnown = true
			if h.Cwd != "" {
				s.cwd = h.Cwd
			}
		} else if h := unpackLegacyHello(body); h != nil {
			// 兼容 v1.0.x：hello 是「主机名\n用户\n工作目录」三段文本
			s.Hello = h
			s.HelloKnown = true
			if h.Cwd != "" {
				s.cwd = h.Cwd
			}
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	return s
}

func (s *Session) Dead() bool { return s.dead.Load() }

func (s *Session) MarkDead() { s.dead.Store(true) }

// TryLock 探测会话是否空闲。心跳等后台探测只在空闲会话上做，
// 避免与正在进行的请求-应答抢读。
func (s *Session) TryLock() bool { return s.mu.TryLock() }

func (s *Session) Unlock() { s.mu.Unlock() }

// LastUsed 最近一次成功收发的时间，用于会话列表展示（并发安全）。
func (s *Session) LastUsed() time.Time { return time.Unix(0, s.lastUsedNano.Load()) }

// GetCwd 返回最近已知的远端工作目录（并发安全）。
func (s *Session) GetCwd() string {
	s.cwdMu.RLock()
	defer s.cwdMu.RUnlock()
	return s.cwd
}

func (s *Session) setCwd(dir string) {
	s.cwdMu.Lock()
	s.cwd = dir
	s.cwdMu.Unlock()
}

// KV 把会话信息压成结构化输出字段。
func (s *Session) KV() map[string]any {
	if s == nil {
		return nil
	}
	kv := map[string]any{
		"id":          s.ID,
		"peer":        s.Peer,
		"hello_known": s.HelloKnown,
	}
	if s.HelloKnown && s.Hello != nil {
		kv["host"] = s.Hello.Host
		kv["user"] = formatUser(s.Hello.Domain, s.Hello.User)
		kv["cwd"] = s.GetCwd()
		kv["os"] = s.Hello.OS
		kv["arch"] = s.Hello.Arch
		kv["elevated"] = s.Hello.Elevated
		kv["integrity"] = s.Hello.Integrity
	}
	return kv
}

func formatUser(domain, user string) string {
	if domain == "" {
		return user
	}
	return domain + `\` + user
}

// CloseGracefully 尝试先发退出指令再关连接；若会话正忙则直接断开，避免关闭时阻塞等待长命令。
func (s *Session) CloseGracefully(wait time.Duration) {
	if s == nil {
		return
	}
	defer s.Close()
	if s.Dead() || s.conn == nil {
		return
	}
	if !s.mu.TryLock() {
		return
	}
	defer s.mu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(wait))
	_ = s.c.Send(proto.MsgCmdReq, []byte(proto.ExitCommand))
	_ = s.conn.SetReadDeadline(time.Now().Add(wait))
	_, _, _ = s.c.Recv()
}

func (s *Session) Close() {
	s.dead.Store(true)
	if s.conn != nil {
		_ = s.conn.Close()
	}
}

func (s *Session) touch() { s.lastUsedNano.Store(time.Now().UnixNano()) }

// unpackLegacyHello 解析 v1.0.x 的三段文本 hello，失败返回 nil。
func unpackLegacyHello(b []byte) *hello.HelloInfo {
	parts := strings.Split(string(b), "\n")
	if len(parts) < 3 {
		return nil
	}
	h := &hello.HelloInfo{Host: parts[0], User: parts[1], Cwd: parts[2]}
	if h.Host == "" {
		return nil
	}
	if i := strings.Index(h.User, `\`); i > 0 {
		h.Domain = h.User[:i]
		h.User = h.User[i+1:]
	}
	return h
}

// Desc 一行会话描述，用于列表和提示符。
func (s *Session) Desc() string {
	if s.Hello == nil {
		return fmt.Sprintf("#%d %s", s.ID, s.Peer)
	}
	return fmt.Sprintf("#%d %s (%s) %s", s.ID, s.Hello.Host, s.Peer, formatUser(s.Hello.Domain, s.Hello.User))
}

// armRead 在每次读之前重置超时。收到 proto.MsgBusy 也会重新计时，
// 所以只要 agent 还在发忙信号，长命令就不会被误判超时。
func (s *Session) armRead() {
	if s.readTimeout > 0 && s.conn != nil {
		_ = s.conn.SetReadDeadline(time.Now().Add(s.readTimeout))
	}
}

// recvResp 读一个期望类型的响应，跳过执行期穿插的 proto.MsgBusy。
func (s *Session) recvResp(expected byte) ([]byte, error) {
	for {
		s.armRead()
		typ, body, err := s.c.Recv()
		if err != nil {
			s.MarkDead()
			return nil, err
		}
		if typ == proto.MsgBusy {
			s.touch()
			continue
		}
		if typ != expected {
			return nil, fmt.Errorf("协议异常：期望 0x%02X，收到 0x%02X", expected, typ)
		}
		s.touch()
		return body, nil
	}
}

// SendCtrlIdentity 把自己的身份上报给 agent（单向，不需要应答）。
// 调用方必须先根据对端 agent 版本决定要不要发，详见 controller.supportsCtrlHello。
func (s *Session) SendCtrlIdentity(info *hello.CtrlInfo) error {
	body, err := info.Marshal()
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead.Load() {
		return errSessionDead
	}
	if err := s.c.Send(proto.MsgCtrlHello, body); err != nil {
		s.MarkDead()
		return err
	}
	return nil
}

func (s *Session) Cmd(line string) (CmdResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead.Load() {
		return CmdResult{}, errSessionDead
	}
	if err := s.c.Send(proto.MsgCmdReq, []byte(line)); err != nil {
		s.MarkDead()
		return CmdResult{}, err
	}
	body, err := s.recvResp(proto.MsgCmdResp)
	if err != nil {
		return CmdResult{}, err
	}
	exit, out, errOut, perr := proto.UnpackCmdResp(body)
	if perr != nil {
		return CmdResult{}, perr
	}
	return CmdResult{Exit: exit, Out: out, Err: errOut}, nil
}

// RunScript 把脚本整体交给 agent 落盘执行，避免命令行被安全策略拦。
func (s *Session) RunScript(interp byte, script []byte) (CmdResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead.Load() {
		return CmdResult{}, errSessionDead
	}
	if err := s.c.Send(proto.MsgRunScript, proto.PackRunScript(interp, script)); err != nil {
		s.MarkDead()
		return CmdResult{}, err
	}
	body, err := s.recvResp(proto.MsgCmdResp)
	if err != nil {
		return CmdResult{}, err
	}
	exit, out, errOut, perr := proto.UnpackCmdResp(body)
	if perr != nil {
		return CmdResult{}, perr
	}
	return CmdResult{Exit: exit, Out: out, Err: errOut}, nil
}

func (s *Session) SetCwd(target string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead.Load() {
		return "", errSessionDead
	}
	if err := s.c.Send(proto.MsgSetCwd, []byte(target)); err != nil {
		s.MarkDead()
		return "", err
	}
	body, err := s.recvResp(proto.MsgStatus)
	if err != nil {
		return "", err
	}
	ok, msg, err := proto.UnpackStatus(body)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New(msg)
	}
	s.setCwd(msg)
	return msg, nil
}

// PingLocked 发一次心跳，timeout 内没收到 proto.MsgPong 则返回错误。
// 调用方必须已持有 s.mu（或用 TryLock 探到空闲）。
func (s *Session) PingLocked(timeout time.Duration) error {
	if s.dead.Load() {
		return errSessionDead
	}
	_ = s.conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = s.conn.SetReadDeadline(time.Time{}) }()

	if err := s.c.Send(proto.MsgPing, nil); err != nil {
		return err
	}
	for {
		typ, _, err := s.c.Recv()
		if err != nil {
			return err
		}
		if typ == proto.MsgBusy {
			s.touch()
			continue
		}
		if typ != proto.MsgPong {
			return fmt.Errorf("心跳应答异常 0x%02X", typ)
		}
		s.touch()
		return nil
	}
}

// Upload 上传本地文件。agent 侧如有同名 .part 会从断点续传。
func (s *Session) Upload(local, remote string, showProgress bool) (string, error) {
	f, err := os.Open(local)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", fmt.Errorf("是目录，不是文件: %s", local)
	}
	if remote == "" {
		remote = filepath.Base(local)
	}

	var sum []byte
	if s.checksum {
		// 复用已打开的文件句柄计算哈希，避免重复打开与 TOCTOU 竞争。
		h, herr := proto.HashReader(f)
		if herr != nil {
			return "", fmt.Errorf("计算文件 SHA-256 失败: %w", herr)
		}
		if _, serr := f.Seek(0, io.SeekStart); serr != nil {
			return "", serr
		}
		sum = h
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead.Load() {
		return "", errSessionDead
	}

	total := uint64(info.Size())
	if err := s.c.Send(proto.MsgFileStart, proto.PackFileStart(remote, total, sum)); err != nil {
		s.MarkDead()
		return "", err
	}

	body, err := s.recvResumeOrStatus()
	if err != nil {
		return "", err
	}
	if body.typ == proto.MsgStatus {
		_, msg, _ := proto.UnpackStatus(body.body)
		return "", fmt.Errorf("%s", msg)
	}
	offset, err := proto.UnpackU64(body.body)
	if err != nil {
		return "", err
	}
	if offset > total {
		offset = 0
	}
	if offset > 0 {
		if _, err := f.Seek(int64(offset), io.SeekStart); err != nil {
			_ = s.c.Send(proto.MsgStatus, proto.PackStatus(false, err.Error()))
			_, _ = s.recvResp(proto.MsgStatus)
			return "", err
		}
	}

	bar := progress.NewProgress(os.Stdout, filepath.Base(local), total, showProgress)
	bar.SetDone(offset)
	buf := make([]byte, proto.ChunkSize)
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			if err := s.c.Send(proto.MsgFileChunk, buf[:n]); err != nil {
				s.MarkDead()
				return "", err
			}
			bar.Add(n)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			// 主动通知对端中止，保持连接协议同步，避免对端永久等待。
			_ = s.c.Send(proto.MsgStatus, proto.PackStatus(false, rerr.Error()))
			_, _ = s.recvResp(proto.MsgStatus)
			return "", rerr
		}
	}
	if err := s.c.Send(proto.MsgFileEnd, nil); err != nil {
		s.MarkDead()
		return "", err
	}
	bar.Done()

	respBody, err := s.recvResp(proto.MsgStatus)
	if err != nil {
		return "", err
	}
	ok, msg, err := proto.UnpackStatus(respBody)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("%s", msg)
	}
	return msg, nil
}

// respFrame 携带类型和正文，供需要区分多种合法响应的调用点使用。
type respFrame struct {
	typ  byte
	body []byte
}

// recvResumeOrStatus 读上传阶段的首个响应：agent 可能回续传偏移，也可能直接回错误状态。
func (s *Session) recvResumeOrStatus() (respFrame, error) {
	for {
		s.armRead()
		typ, body, err := s.c.Recv()
		if err != nil {
			s.MarkDead()
			return respFrame{}, err
		}
		if typ == proto.MsgBusy {
			s.touch()
			continue
		}
		if typ != proto.MsgResumeAck && typ != proto.MsgStatus {
			return respFrame{}, fmt.Errorf("协议异常：期望续传偏移或状态，收到 0x%02X", typ)
		}
		s.touch()
		return respFrame{typ: typ, body: body}, nil
	}
}

// cleanRemoteBaseName 跨平台安全提取远端文件名：
// 同时按 \ 与 / 切分（防止 macOS/Linux 上把 Windows 完整路径或 ../ 当成普通文件名），
// 拒绝空串、.、.. 及含控制字符或路径分隔符的名称。
func cleanRemoteBaseName(remotePath string) (string, error) {
	s := strings.TrimSpace(remotePath)
	s = strings.TrimRight(s, `/\`)
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		s = s[i+1:]
	}
	if s == "" || s == "." || s == ".." {
		return "", fmt.Errorf("远端文件名非法: %q", remotePath)
	}
	if strings.ContainsAny(s, "\x00\r\n:") {
		return "", fmt.Errorf("远端文件名含非法字符: %q", remotePath)
	}
	return s, nil
}

// Download 从 agent 下载文件。本地已有 <目标>.part 时从断点续传。
func (s *Session) Download(remote, outDir string, showProgress bool) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead.Load() {
		return "", errSessionDead
	}
	if err := s.c.Send(proto.MsgPullReq, []byte(remote)); err != nil {
		s.MarkDead()
		return "", err
	}

	var (
		f       *os.File
		bw      *bufio.Writer
		dest    string
		part    string
		total   uint64
		written uint64
		offset  uint64
		sum     []byte
		hasher  hash.Hash
		bar     *progress.Progress
	)
	defer func() {
		if bw != nil {
			_ = bw.Flush()
		}
		if f != nil {
			_ = f.Close()
		}
	}()

	for {
		s.armRead()
		typ, body, err := s.c.Recv()
		if err != nil {
			s.MarkDead()
			return "", err
		}
		if typ == proto.MsgBusy {
			s.touch()
			continue
		}
		switch typ {
		case proto.MsgStatus:
			ok, msg, uerr := proto.UnpackStatus(body)
			if uerr != nil {
				return "", uerr
			}
			if !ok {
				return "", fmt.Errorf("%s", msg)
			}
			return msg, nil

		case proto.MsgFileStart:
			name, size, hashBytes, uerr := proto.UnpackFileStart(body)
			if uerr != nil {
				return "", uerr
			}
			base, berr := cleanRemoteBaseName(name)
			if berr != nil {
				_ = s.c.Send(proto.MsgStatus, proto.PackStatus(false, berr.Error()))
				return "", berr
			}
			if err := os.MkdirAll(outDir, 0o755); err != nil {
				return "", err
			}
			dest = filepath.Join(outDir, base)
			part = dest + ".part"

			offset = 0
			if fi, statErr := os.Stat(part); statErr == nil {
				offset = uint64(fi.Size())
				if offset > size {
					_ = os.Remove(part)
					offset = 0
				}
			}

			flags := os.O_CREATE | os.O_WRONLY
			if offset == 0 {
				flags |= os.O_TRUNC
			}
			f, err = os.OpenFile(part, flags, 0o644)
			if err != nil {
				return "", err
			}
			if offset > 0 {
				if _, err := f.Seek(int64(offset), io.SeekStart); err != nil {
					return "", err
				}
			}
			bw = bufio.NewWriterSize(f, fileIOBufSize)
			written = offset

			if err := s.c.Send(proto.MsgResumeReq, proto.PackU64(offset)); err != nil {
				s.MarkDead()
				return "", err
			}

			total = size
			sum = hashBytes
			if len(sum) == sha256.Size && offset == 0 {
				// 从零开始下载时流式计算 SHA-256，免去落盘后再重读一遍文件。
				hasher = sha256.New()
			}
			bar = progress.NewProgress(os.Stdout, base, total, showProgress)
			bar.SetDone(offset)

		case proto.MsgFileChunk:
			if f == nil {
				return "", errors.New("协议异常：未收到文件头就收到数据块")
			}
			if _, err := bw.Write(body); err != nil {
				return "", err
			}
			if hasher != nil {
				_, _ = hasher.Write(body)
			}
			written += uint64(len(body))
			bar.Add(len(body))

		case proto.MsgFileEnd:
			if f == nil {
				return "", errors.New("协议异常：未收到文件头就收到结束标记")
			}
			if err := bw.Flush(); err != nil {
				return "", err
			}
			bw = nil
			if err := f.Close(); err != nil {
				return "", err
			}
			f = nil
			bar.Done()

			if written != total {
				return "", fmt.Errorf("下载不完整：收到 %d 字节，声明 %d 字节（已保留 %s）", written, total, part)
			}
			if len(sum) == sha256.Size {
				var actual []byte
				var herr error
				if hasher != nil {
					actual = hasher.Sum(nil)
				} else {
					actual, herr = proto.FileSHA256(part)
				}
				if herr != nil || !bytes.Equal(actual, sum) {
					_ = os.Remove(part)
					return "", errors.New("SHA-256 校验失败，已删除 .part")
				}
			}
			if err := os.Rename(part, dest); err != nil {
				return "", err
			}
			s.touch()
			return fmt.Sprintf("%s（%s）", dest, progress.HumanBytes(total)), nil

		default:
			return "", fmt.Errorf("协议异常：意外消息 0x%02X", typ)
		}
	}
}
