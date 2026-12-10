package controller

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"axon/internal/emit"
	"axon/internal/hello"
	"axon/internal/session"
	"axon/internal/transport"
	"axon/internal/winutil"
)

var errQuit = errors.New("退出控制端")

type ctlEvent struct {
	kind string
	sess *session.Session
	err  error
}

// Options 控制端的运行选项。
type Options struct {
	Exec        []string
	Heartbeat   int
	HBTimeout   int
	ReadTimeout int
	Checksum    bool
	JSON        bool
	LogPath     string
	// Secret 可选预共享密钥；非空时启用 X25519 + HMAC-SHA256 双向认证与 AES-256-GCM 传输加密。
	Secret string
	// Allow listen 模式下允许连入的来源 IP/CIDR 列表，空表示不限制。
	Allow []string
	// Operator 上报给被控端的操作人标识，空串时用「用户@主机」。
	Operator string
	// Version 控制端版本，随身份帧一起上报。
	Version string
}

type controller struct {
	bind   string
	port   int
	outDir string
	tty    bool
	em     *emit.Emitter

	hbTimeout   time.Duration
	readTimeout time.Duration
	checksum    bool
	secret      string
	allowList   *transport.AllowList
	operator    string
	version     string

	sessions []*session.Session
	current  *session.Session
	nextID   int

	events    chan ctlEvent
	done      chan struct{}
	closeOnce sync.Once
}

func newController(bind string, port int, outDir string, opts Options) (*controller, error) {
	al, err := transport.ParseAllowList(opts.Allow)
	if err != nil {
		return nil, err
	}
	em, err := emit.New(opts.JSON, opts.LogPath)
	if err != nil {
		return nil, err
	}
	return &controller{
		bind:        bind,
		port:        port,
		outDir:      outDir,
		tty:         winutil.IsTerminal(os.Stdout) && !opts.JSON,
		em:          em,
		hbTimeout:   time.Duration(opts.HBTimeout) * time.Second,
		readTimeout: time.Duration(opts.ReadTimeout) * time.Second,
		checksum:    opts.Checksum,
		secret:      opts.Secret,
		allowList:   al,
		operator:    opts.Operator,
		version:     opts.Version,
		events:      make(chan ctlEvent, 64),
		done:        make(chan struct{}),
		nextID:      1,
	}, nil
}

func (ctl *controller) signalDone() {
	ctl.closeOnce.Do(func() { close(ctl.done) })
}

func (ctl *controller) pushEvent(ev ctlEvent) {
	select {
	case ctl.events <- ev:
	case <-ctl.done:
	}
}

func RunListen(ctx context.Context, bind string, port int, outDir string, opts Options) error {
	ctl, err := newController(bind, port, outDir, opts)
	if err != nil {
		return err
	}
	defer ctl.em.Close()
	defer ctl.signalDone()

	addr := net.JoinHostPort(bind, strconv.Itoa(port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", addr, err)
	}
	defer ln.Close()

	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-ctl.done:
		}
	}()

	if opts.Secret != "" {
		ctl.em.Info("[*] 监听 %s（已启用 PSK+X25519+AES-256-GCM 传输加密），等待 agent 连入（Ctrl+C 取消）...\n", addr)
	} else {
		ctl.em.Info("[*] 监听 %s，等待 agent 连入（Ctrl+C 取消）...\n", addr)
		if !transport.IsLoopbackBind(bind) {
			msg := fmt.Sprintf("当前在非回环地址 %s 明文无鉴权监听，建议启用 -secret 与 -allow 限制来源", bind)
			ctl.em.ErrInfo("[!] %s\n", msg)
			ctl.em.Event("warning", map[string]any{"kind": "insecure_listen", "msg": msg})
		}
	}
	if opts.Heartbeat > 0 {
		ctl.em.Info("[*] 心跳：每 %d 秒探测，%d 秒无应答判定掉线\n", opts.Heartbeat, opts.HBTimeout)
	}
	ctl.em.Event("listen", map[string]any{
		"addr": addr, "heartbeat": opts.Heartbeat, "encrypted": opts.Secret != "",
	})
	go ctl.acceptLoop(ln)

	if len(opts.Exec) > 0 {
		return ctl.runExec(ctx, opts.Exec)
	}
	return ctl.runInteractive(ctx, opts.Heartbeat)
}

// RunConnect 控制端主动连入模式：目标机用 -mode bind 在监听，本机去连。
func RunConnect(ctx context.Context, server string, port int, outDir string, opts Options) error {
	ctl, err := newController("", port, outDir, opts)
	if err != nil {
		return err
	}
	defer ctl.em.Close()
	defer ctl.signalDone()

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

	s := session.New(1, conn, ctl.readTimeout, ctl.checksum)
	ctl.sessions = []*session.Session{s}
	ctl.current = s
	ctl.nextID = 2

	if opts.Secret != "" {
		ctl.em.Info("[*] 已连接 %s（已加密）\n", addr)
	} else {
		ctl.em.Info("[*] 已连接 %s\n", addr)
	}
	ctl.announce(s)
	ctl.sendIdentity(s)
	ctl.warnProxy(server, s)
	if opts.Heartbeat > 0 {
		ctl.em.Info("[*] 心跳：每 %d 秒探测，%d 秒无应答判定掉线\n", opts.Heartbeat, opts.HBTimeout)
	}

	if len(opts.Exec) > 0 {
		defer ctl.shutdown()
		for _, line := range opts.Exec {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			ctl.em.Info("PS > %s\n", line)
			if derr := ctl.dispatch(line); derr != nil {
				return derr
			}
		}
		return nil
	}
	return ctl.runInteractive(ctx, opts.Heartbeat)
}

// warnProxy 提示 127.0.0.1 可能被透明代理转到了别的机器。
// 只有确实拿到对端主机名时才判断，否则会把“未知”当成“不匹配”误报。
func (ctl *controller) warnProxy(server string, s *session.Session) {
	if s.Hello == nil || !s.HelloKnown || s.Hello.Host == "" || s.Hello.Host == "?" {
		return
	}
	if server != "127.0.0.1" && !strings.EqualFold(server, "localhost") {
		return
	}
	local, _ := os.Hostname()
	if local == "" || strings.EqualFold(local, s.Hello.Host) {
		return
	}
	msg := fmt.Sprintf("连接 127.0.0.1 却落在主机 %s（本机是 %s），中间可能有代理转发；确认操作对象正确再继续", s.Hello.Host, local)
	ctl.em.ErrInfo("[!] %s\n", msg)
	ctl.em.Event("warning", map[string]any{"kind": "proxy_redirect", "msg": msg})
}

func (ctl *controller) acceptLoop(ln net.Listener) {
	for {
		raw, err := ln.Accept()
		if err != nil {
			ctl.pushEvent(ctlEvent{kind: "listen-closed", err: err})
			return
		}
		if !ctl.allowList.Allow(raw.RemoteAddr()) {
			peer := raw.RemoteAddr().String()
			_ = raw.Close()
			ctl.pushEvent(ctlEvent{
				kind: "warn",
				err:  fmt.Errorf("拒绝未在 -allow 白名单内的来源连接: %s", peer),
			})
			continue
		}
		go func(raw net.Conn) {
			if tcp, ok := raw.(*net.TCPConn); ok {
				_ = tcp.SetNoDelay(true)
				_ = tcp.SetKeepAlive(true)
			}
			peer := raw.RemoteAddr().String()
			conn, herr := transport.WrapServer(raw, ctl.secret)
			if herr != nil {
				_ = raw.Close()
				ctl.pushEvent(ctlEvent{
					kind: "warn",
					err:  fmt.Errorf("来源 %s 加密握手失败: %v", peer, herr),
				})
				return
			}
			s := session.New(0, conn, ctl.readTimeout, ctl.checksum)
			ctl.pushEvent(ctlEvent{kind: "new", sess: s})
		}(raw)
	}
}

// sendIdentity 把自己的身份交给被控端，让它能在本机打印「谁在操作」。
// 旧 agent 收到未知帧会直接断连，所以先看对端上报的 agent 版本。
func (ctl *controller) sendIdentity(s *session.Session) {
	if s == nil || !s.HelloKnown || s.Hello == nil {
		return
	}
	if !supportsCtrlHello(s.Hello.AgentVer) {
		ctl.em.Event("ctrl_identity_skipped", map[string]any{
			"id": s.ID, "agent_version": s.Hello.AgentVer,
			"reason": "对方 agent 版本不支持身份帧（需 0.2.0+）",
		})
		return
	}
	info := hello.LocalCtrl(ctl.operator, ctl.version)
	if err := s.SendCtrlIdentity(info); err != nil {
		ctl.em.Event("error", map[string]any{"id": s.ID, "msg": "上报控制端身份失败: " + err.Error()})
		return
	}
	ctl.em.Event("ctrl_identity", map[string]any{
		"id": s.ID, "operator": info.Operator, "host": info.Host, "ver": info.Ver,
	})
}

// supportsCtrlHello 判断对端 agent 能不能识别控制端身份帧。
// 0.2.0 起支持；更早的 0.1.x 以及旧扁平目录的 1.x 版本线都不支持。
func supportsCtrlHello(ver string) bool {
	v := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return major == 0 && minor >= 2
}

func (ctl *controller) announce(s *session.Session) {
	if !s.HelloKnown || s.Hello == nil {
		ctl.em.Info("[+] 会话 #%d 上线：%s（对端未上报环境画像，可能是旧版本 agent）\n", s.ID, s.Peer)
		ctl.em.Event("session_up", s.KV())
		return
	}
	h := s.Hello
	role := "标准用户"
	if h.Elevated {
		role = "管理员(已提权)"
	} else if h.Integrity == "" {
		// 旧版 agent 没有权限字段，不能直接当“标准用户”报
		role = "权限未知"
	}
	ctl.em.Info("[+] 会话 #%d 上线：%s（%s，%s）%s %s | %s\n",
		s.ID, h.Host, userOf(s), role, h.OS, h.OSBuild, h.Arch)
	ctl.em.Info("    工作目录 %s\n    对端 %s | 本地时间 %s | 开机 %s\n", h.Cwd, s.Peer, h.LocalTime, h.BootTime)
	ctl.em.Event("session_up", s.KV())
	// 旧版 agent 的 hello 不带权限信息，此时 Integrity 为空，不做权限结论。
	if h.Integrity != "" && h.NeedsElevation() {
		ctl.em.Info("[!] 当前为标准用户，读安全日志/改系统设置会失败；需要时以管理员身份重启目标侧进程\n")
	}
}

func (ctl *controller) handleEvent(ev ctlEvent) {
	switch ev.kind {
	case "new":
		ev.sess.ID = ctl.nextID
		ctl.nextID++
		ctl.sessions = append(ctl.sessions, ev.sess)
		if ctl.current == nil || ctl.current.Dead() {
			ctl.current = ev.sess
		}
		ctl.announce(ev.sess)
		// 在分配会话编号之后上报身份，确保审计日志中的 id 字段准确无误。
		ctl.sendIdentity(ev.sess)
	case "warn":
		if ev.err != nil {
			ctl.em.ErrInfo("[!] %v\n", ev.err)
			ctl.em.Event("warning", map[string]any{"msg": ev.err.Error()})
		}
	case "listen-closed":
		if ev.err != nil && !errors.Is(ev.err, net.ErrClosed) {
			ctl.em.ErrInfo("[!] 监听结束: %v\n", ev.err)
			ctl.em.Event("error", map[string]any{"msg": ev.err.Error()})
		}
	case "dead":
		ctl.em.Info("[-] 会话 #%d %s 心跳超时，已判定掉线\n", ev.sess.ID, hostOf(ev.sess))
		ctl.em.Event("session_down", map[string]any{"id": ev.sess.ID, "host": hostOf(ev.sess), "reason": "heartbeat_timeout"})
		ctl.removeSession(ev.sess)
		ev.sess.Close()
	}
}

func hostOf(s *session.Session) string {
	if s != nil && s.Hello != nil && s.Hello.Host != "" {
		return s.Hello.Host
	}
	if s != nil {
		return s.Peer
	}
	return "?"
}

func userOf(s *session.Session) string {
	if s == nil || s.Hello == nil {
		return "?"
	}
	if s.Hello.Domain == "" {
		return s.Hello.User
	}
	return s.Hello.Domain + `\` + s.Hello.User
}

// currentSession 返回当前会话；当前会话已断开时自动切到第一个存活会话。
func (ctl *controller) currentSession() *session.Session {
	if ctl.current != nil && !ctl.current.Dead() {
		return ctl.current
	}
	for _, s := range ctl.sessions {
		if !s.Dead() {
			ctl.current = s
			return s
		}
	}
	ctl.current = nil
	return nil
}

// probeAll 对所有空闲会话并发发一次心跳。
// 忙（正在执行命令或传文件）的会话本轮跳过，避免与命令的请求-应答抢读。
func (ctl *controller) probeAll() {
	for _, s := range ctl.sessions {
		if s.Dead() {
			continue
		}
		if !s.TryLock() {
			continue
		}
		go func(s *session.Session) {
			defer s.Unlock()
			if err := s.PingLocked(ctl.hbTimeout); err != nil {
				s.MarkDead()
				ctl.pushEvent(ctlEvent{kind: "dead", sess: s})
			}
		}(s)
	}
}

func (ctl *controller) removeSession(s *session.Session) {
	out := ctl.sessions[:0]
	for _, x := range ctl.sessions {
		if x != s {
			out = append(out, x)
		}
	}
	ctl.sessions = out
	if ctl.current == s {
		ctl.current = nil
	}
}

func (ctl *controller) aliveSessions() []*session.Session {
	var out []*session.Session
	for _, s := range ctl.sessions {
		if !s.Dead() {
			out = append(out, s)
		}
	}
	return out
}

func (ctl *controller) runExec(ctx context.Context, lines []string) error {
	for len(ctl.aliveSessions()) == 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ev, ok := <-ctl.events:
			if !ok {
				return errors.New("监听已关闭")
			}
			if ev.kind == "listen-closed" {
				ctl.handleEvent(ev)
				if ev.err != nil {
					return ev.err
				}
				return errors.New("监听已关闭")
			}
			ctl.handleEvent(ev)
		}
	}
	ctl.current = ctl.aliveSessions()[0]
	defer ctl.shutdown()

	for _, line := range lines {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		ctl.em.Info("PS > %s\n", line)
		if err := ctl.dispatch(line); err != nil {
			return err
		}
	}
	return nil
}

func (ctl *controller) runInteractive(ctx context.Context, heartbeat int) error {
	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
		for sc.Scan() {
			select {
			case lines <- sc.Text():
			case <-ctl.done:
				return
			}
		}
		close(lines)
	}()

	var hbC <-chan time.Time
	if heartbeat > 0 {
		t := time.NewTicker(time.Duration(heartbeat) * time.Second)
		defer t.Stop()
		hbC = t.C
	}

	ctl.printPrompt()
	for {
		select {
		case <-ctx.Done():
			if ctl.tty {
				fmt.Print("\n")
			}
			ctl.shutdown()
			return nil

		case ev, ok := <-ctl.events:
			if !ok {
				ctl.shutdown()
				return nil
			}
			if ctl.tty {
				fmt.Print("\n")
			}
			ctl.handleEvent(ev)
			ctl.printPrompt()

		case <-hbC:
			// 心跳静默触发，不再无故重复打印提示符刷屏。
			ctl.probeAll()

		case line, ok := <-lines:
			if !ok {
				ctl.shutdown()
				return nil
			}
			line = strings.TrimSpace(line)
			if line != "" {
				if err := ctl.dispatch(line); err != nil {
					if errors.Is(err, errQuit) {
						ctl.shutdown()
						return nil
					}
					ctl.em.ErrInfo("[!] %v\n", err)
					ctl.em.Event("error", map[string]any{"msg": err.Error()})
				}
			}
			ctl.printPrompt()
		}
	}
}

func (ctl *controller) printPrompt() {
	if !ctl.tty {
		return
	}
	if s := ctl.current; s != nil && !s.Dead() {
		fmt.Printf("[#%d %s] PS > ", s.ID, hostOf(s))
		return
	}
	fmt.Print("PS > ")
}

func (ctl *controller) shutdown() {
	ctl.signalDone()
	for _, s := range ctl.sessions {
		s.CloseGracefully(400 * time.Millisecond)
	}
	ctl.sessions = nil
	ctl.current = nil
	ctl.em.Info("[*] 控制端已关闭\n")
	ctl.em.Event("shutdown", nil)
}
