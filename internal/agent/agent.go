//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"axon/internal/guard"
	"axon/internal/hello"
	"axon/internal/proto"
	"axon/internal/trace"
	"axon/internal/transport"
	"axon/internal/winutil"
)

const (
	createNoWindow = 0x08000000
	// busyInterval 命令执行期间向控制端报活的间隔。
	busyInterval = 5 * time.Second
)

var errPeerExit = errors.New("对端要求退出")

type state struct {
	cwd        string
	cmdTimeout int
	noScripts  bool
	maxOutput  int
	checksum   bool
	version    string
	ctrl       *hello.CtrlInfo
	guard      *guard.Guard
	noBackup   bool
}

// Options 汇总 agent / bind 两种模式共用的执行选项。
// Version 由入口传入，环境画像上报给控制端。
type Options struct {
	CmdTimeout int
	NoScripts  bool
	MaxOutput  int
	Checksum   bool
	Version    string
	// Secret 可选预共享密钥；非空时启用 X25519 + HMAC-SHA256 双向认证与 AES-256-GCM 传输加密。
	Secret string
	// Allow bind 模式下允许连入的来源 IP/CIDR 列表，空表示不限制。
	Allow []string
	// Trace 是否在被控端打印执行明细（默认开）。
	Trace bool
	// TracePreview 每条命令/脚本回显多少行输出，0 表示只打字节数。
	TracePreview int
	// TraceLog JSONL 审计文件路径；空串用默认路径，"off" 关闭。
	TraceLog string
	// Guard 是否启用删除/覆盖预检（-guard，默认开）。
	Guard bool
	// ReadOnly 只读硬模式（-readonly）。
	ReadOnly bool
	// Protect 额外保护的目录前缀（-protect，可多次）。
	Protect []string
	// NoBackup 上传覆盖时不备份原文件（-no-backup）。
	NoBackup bool
}

// newTracer 建一个进程级 Tracer：所有会话共用一个审计文件。
// 颜色只在真实终端上开启，重定向到文件/管道时自动关掉。
func (o Options) newTracer() *trace.Tracer {
	tr, err := trace.New(trace.Options{
		Console: o.Trace,
		Preview: o.TracePreview,
		LogPath: o.TraceLog,
		Color:   winutil.IsTerminal(os.Stderr),
		Out:     os.Stderr,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] 明细初始化失败: %v\n", err)
		return nil
	}
	return tr
}

func (o Options) newGuard() *guard.Guard {
	return guard.New(guard.Options{
		Enabled:      o.Guard,
		ReadOnly:     o.ReadOnly,
		ExtraProtect: o.Protect,
		UserProfile:  os.Getenv("USERPROFILE"),
	})
}

func (o Options) newState(g *guard.Guard) *state {
	return &state{
		cwd:        winutil.InitialCwd(),
		cmdTimeout: o.CmdTimeout,
		noScripts:  o.NoScripts,
		maxOutput:  o.MaxOutput,
		checksum:   o.Checksum,
		version:    o.Version,
		guard:      g,
		noBackup:   o.NoBackup,
	}
}

// RunReverse 目标机反向连出模式。ctx 取消或收到 !exit 时干净退出（保证审计日志落盘关闭）。
func RunReverse(ctx context.Context, server string, port int, once bool, retrySec int, opts Options) {
	tr := opts.newTracer()
	defer tr.Close()
	g := opts.newGuard()

	if retrySec < 1 {
		retrySec = 1
	}

	var sid int32
	for {
		if ctx.Err() != nil {
			return
		}
		id := int(atomic.AddInt32(&sid, 1))
		err := reverseSession(ctx, server, port, opts, g, tr, id)
		if errors.Is(err, errPeerExit) || ctx.Err() != nil {
			return
		}
		if err != nil {
			tr.Notice("%v，%d 秒后重试", err, retrySec)
		}
		if once {
			return
		}
		timer := time.NewTimer(time.Duration(retrySec) * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func reverseSession(ctx context.Context, server string, port int, opts Options, g *guard.Guard, tr *trace.Tracer, sid int) error {
	addr := net.JoinHostPort(server, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("连接 %s 失败: %w", addr, err)
	}
	if tcp, ok := raw.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
		_ = tcp.SetKeepAlive(true)
	}
	conn, err := transport.WrapClient(raw, opts.Secret)
	if err != nil {
		_ = raw.Close()
		return fmt.Errorf("加密握手失败: %w", err)
	}
	defer conn.Close()
	return agentServeConn(ctx, conn, opts.newState(g), tr, sid, conn.RemoteAddr().String())
}

// RunBind 目标机监听模式：在本机端口上等控制端连进来。
// 每个连接一个独立会话（独立工作目录），可先后或同时被多个控制端使用；
// 收到 !exit 只结束当前连接，进程继续监听；ctx 取消时优雅退出。
func RunBind(ctx context.Context, bind string, port int, opts Options) error {
	allowList, err := transport.ParseAllowList(opts.Allow)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(bind, strconv.Itoa(port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", addr, err)
	}
	defer ln.Close()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	tr := opts.newTracer()
	defer tr.Close()
	g := opts.newGuard()

	if opts.Secret != "" {
		tr.Notice("监听 %s（已启用 PSK+X25519+AES-256-GCM 传输加密），等待控制端连入（Ctrl+C 停止）", addr)
	} else {
		tr.Notice("监听 %s，等待控制端连入（Ctrl+C 停止）", addr)
		if !transport.IsLoopbackBind(bind) {
			tr.Notice("警告：当前在非回环地址 %s 明文无鉴权监听，建议启用 -secret 与 -allow 限制来源", bind)
		}
	}
	if p := tr.LogPath(); p != "" {
		tr.Notice("执行明细同时写入 %s", p)
	}

	var sid int32
	for {
		raw, aerr := ln.Accept()
		if aerr != nil {
			if ctx.Err() != nil || errors.Is(aerr, net.ErrClosed) {
				return nil
			}
			tr.Notice("接受连接失败: %v", aerr)
			continue
		}
		if !allowList.Allow(raw.RemoteAddr()) {
			tr.Notice("拒绝未在 -allow 白名单内的来源连接: %s", raw.RemoteAddr().String())
			_ = raw.Close()
			continue
		}
		go func(raw net.Conn) {
			if tcp, ok := raw.(*net.TCPConn); ok {
				_ = tcp.SetNoDelay(true)
				_ = tcp.SetKeepAlive(true)
			}
			peer := raw.RemoteAddr().String()
			conn, herr := transport.WrapServer(raw, opts.Secret)
			if herr != nil {
				tr.Notice("来源 %s 加密握手失败: %v", peer, herr)
				_ = raw.Close()
				return
			}
			defer conn.Close()

			id := int(atomic.AddInt32(&sid, 1))
			serr := agentServeConn(ctx, conn, opts.newState(g), tr, id, peer)
			if serr != nil && !errors.Is(serr, errPeerExit) && !errors.Is(serr, io.EOF) && ctx.Err() == nil {
				tr.Error(id, serr.Error())
			}
		}(raw)
	}
}

// agentServeConn 在一个已建立的连接上跑会话循环，直到断开、ctx 取消或收到 !exit。
// 期间把每条命令、脚本、文件传输都写进 tr（被控端执行明细）。
func agentServeConn(ctx context.Context, conn net.Conn, st *state, tr *trace.Tracer, sid int, peer string) error {
	// 当进程收到终止信号时主动关闭连接，解除阻塞中的 Recv。
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stopWatch:
		}
	}()
	defer close(stopWatch)

	c := proto.NewConn(conn)

	host, _ := os.Hostname()
	tr.SessionOpen(sid, peer, st.version, host)

	reason := "对端断开"
	defer func() { tr.SessionClose(sid, reason) }()

	helloBody, err := hello.Collect(st.cwd, st.version).Marshal()
	if err != nil {
		return err
	}
	if err := c.Send(proto.MsgHello, helloBody); err != nil {
		return err
	}

	for {
		typ, body, err := c.Recv()
		if err != nil {
			if ctx.Err() != nil {
				reason = "进程终止"
			} else if !errors.Is(err, io.EOF) {
				reason = "读错误: " + err.Error()
			}
			return err
		}
		switch typ {
		case proto.MsgCtrlHello:
			info, herr := hello.UnmarshalCtrl(body)
			if herr != nil {
				tr.Error(sid, "控制端身份解析失败: "+herr.Error())
				continue
			}
			st.ctrl = info
			tr.CtrlIdentity(sid, info.Operator, info.Host, info.Ver)

		case proto.MsgCmdReq:
			cmdline := string(body)
			if strings.TrimSpace(cmdline) == proto.ExitCommand {
				_ = c.Send(proto.MsgCmdResp, proto.PackCmdResp(0, []byte("bye\n"), nil))
				reason = "收到 !exit"
				return errPeerExit
			}
			start := time.Now()
			if d := st.guard.CheckCommand(cmdline, st.cwd); d.Blocked {
				tr.GuardBlock(sid, st.guard.Mode(), cmdline, d.Path, d.Rule)
				if err := c.Send(proto.MsgCmdResp, proto.PackCmdResp(guard.ExitBlocked, nil, []byte(d.Message()))); err != nil {
					reason = "写回失败: " + err.Error()
					return err
				}
				continue
			}
			exit, out, errOut := execCommand(ctx, c, st, cmdline)
			took := time.Since(start)
			tr.Cmd(sid, cmdline, exit, out, errOut, took)
			if err := c.Send(proto.MsgCmdResp, proto.PackCmdResp(exit, out, errOut)); err != nil {
				reason = "写回失败: " + err.Error()
				return err
			}

		case proto.MsgRunScript:
			if interp, script, perr := proto.UnpackRunScript(body); perr == nil {
				if d := st.guard.CheckScript(interp, script, st.cwd); d.Blocked {
					tr.GuardBlock(sid, st.guard.Mode(), "!run 脚本", d.Path, d.Rule)
					if err := c.Send(proto.MsgCmdResp, proto.PackCmdResp(guard.ExitBlocked, nil, []byte(d.Message()))); err != nil {
						reason = "写回失败: " + err.Error()
						return err
					}
					continue
				}
			}
			res, serr := agentRunScript(ctx, c, st, body)
			tr.Script(sid, res.name, res.interp, res.size, res.exit, res.out, res.errOut, res.took)
			if serr != nil {
				reason = "脚本执行异常: " + serr.Error()
				return serr
			}

		case proto.MsgSetCwd:
			target := strings.TrimSpace(string(body))
			from := st.cwd
			reply := st.cwd
			if target != "" {
				resolved := winutil.ResolvePath(st.cwd, target)
				if info, statErr := os.Stat(resolved); statErr != nil {
					tr.Cwd(sid, from, target, false, statErr.Error())
					if err := c.Send(proto.MsgStatus, proto.PackStatus(false, statErr.Error())); err != nil {
						reason = "写回失败: " + err.Error()
						return err
					}
					continue
				} else if !info.IsDir() {
					msg := "不是目录: " + resolved
					tr.Cwd(sid, from, target, false, msg)
					if err := c.Send(proto.MsgStatus, proto.PackStatus(false, msg)); err != nil {
						reason = "写回失败: " + err.Error()
						return err
					}
					continue
				}
				st.cwd = resolved
				reply = resolved
			}
			tr.Cwd(sid, from, reply, true, "")
			if err := c.Send(proto.MsgStatus, proto.PackStatus(true, reply)); err != nil {
				reason = "写回失败: " + err.Error()
				return err
			}

		case proto.MsgPullReq:
			path := winutil.ResolvePath(st.cwd, strings.TrimSpace(string(body)))
			start := time.Now()
			size, failMsg, serr := agentSendFile(c, st, path)
			if serr != nil {
				tr.Download(sid, path, size, time.Since(start), false, "传输中断: "+serr.Error())
				reason = "发送文件失败: " + serr.Error()
				return serr
			}
			if failMsg != "" {
				tr.Download(sid, path, 0, time.Since(start), false, failMsg)
			} else {
				tr.Download(sid, path, size, time.Since(start), true, "")
			}

		case proto.MsgFileStart:
			if st.guard.ReadOnly() {
				msg := "只读模式（-readonly）：拒绝接收文件（退出码 -2）"
				tr.GuardBlock(sid, guard.ModeReadOnly, "upload", "", "readonly_upload")
				if err := c.Send(proto.MsgStatus, proto.PackStatus(false, msg)); err != nil {
					reason = "写回失败: " + err.Error()
					return err
				}
				continue
			}
			start := time.Now()
			got, serr := agentRecvFile(c, st, body)
			tr.Upload(sid, got.dest, got.written, got.resumed, time.Since(start), got.ok, got.msg)
			if serr != nil {
				reason = "接收文件失败: " + serr.Error()
				return serr
			}

		case proto.MsgPing:
			tr.Heartbeat(sid)
			if err := c.Send(proto.MsgPong, nil); err != nil {
				reason = "写回失败: " + err.Error()
				return err
			}

		default:
			msg := fmt.Sprintf("未知消息类型 0x%02X", typ)
			tr.Error(sid, msg)
			reason = "协议错误: " + msg
			return errors.New(msg)
		}
	}
}
