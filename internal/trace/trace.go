package trace

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"axon/internal/progress"
)

// 控制台配色。只在真实终端上启用，重定向到文件/管道时自动关掉。
const (
	ansiReset  = "\x1b[0m"
	ansiDim    = "\x1b[2m"
	ansiBold   = "\x1b[1m"
	ansiCyan   = "\x1b[36m"
	ansiGreen  = "\x1b[32m"
	ansiRed    = "\x1b[31m"
	ansiYellow = "\x1b[33m"
)

// Options 被控端明细打印选项。
type Options struct {
	// Console 是否把明细打到控制台（对应 -trace，默认开）。
	Console bool
	// Preview 每条命令/脚本最多回显多少行输出（对应 -trace-output，默认 10，0 表示只打字节数）。
	Preview int
	// LogPath JSONL 审计文件路径。空串表示用默认路径；"off" 表示不写文件。
	LogPath string
	// Color 是否上色。调用方按 tty 判断后传入。
	Color bool
	// Out 控制台输出目标，默认 os.Stderr（与 agent 既有的 [*]/[!] 提示保持一致）。
	Out io.Writer
	// Now 便于测试注入时钟，默认 time.Now。
	Now func() time.Time
}

// Tracer 负责被控端执行明细：控制台人类可读格式 + JSONL 审计。
// 并发安全，每个会话一个 sid，事件按到达顺序写入。
type Tracer struct {
	out     io.Writer
	preview int
	color   bool
	now     func() time.Time
	mu      sync.Mutex

	hasLog  atomic.Bool
	logFile *os.File
	logPath string

	seq map[int]int          // sid -> 已执行命令序号
	hb  map[int]int          // sid -> 心跳次数
	st  map[int]*sessionStat // sid -> 汇总
	who map[int]string       // sid -> 已上报的操作人
}

type sessionStat struct {
	cmds, scripts, ups, downs int
}

// New 创建 Tracer。Console 为 false 且 LogPath 为 "off" 时返回一个空实现。
func New(opts Options) (*Tracer, error) {
	t := &Tracer{
		out:     opts.Out,
		preview: opts.Preview,
		color:   opts.Color,
		now:     opts.Now,
		seq:     map[int]int{},
		hb:      map[int]int{},
		st:      map[int]*sessionStat{},
		who:     map[int]string{},
	}
	if t.out == nil {
		t.out = os.Stderr
	}
	if t.now == nil {
		t.now = time.Now
	}
	if !opts.Console {
		t.out = nil
	}
	if opts.LogPath != "off" {
		path := opts.LogPath
		if path == "" {
			path = defaultLogPath(t.now())
		}
		if resolved, err := openLog(path); err == nil {
			t.logFile = resolved
			t.logPath = path
			t.hasLog.Store(true)
		} else if fixed, ferr := openLog(filepath.Join(os.TempDir(), filepath.Base(path))); ferr == nil {
			// 当前目录不可写时退到临时目录，仍然要留下明细
			t.logFile = fixed
			t.logPath = fixed.Name()
			t.hasLog.Store(true)
		} else {
			t.consolef("%s[!] 审计日志打开失败：%v（控制台明细不受影响）%s\n", ansiYellow, err, ansiReset)
		}
	}
	return t, nil
}

func defaultLogPath(now time.Time) string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "localhost"
	}
	host = strings.NewReplacer("\\", "-", "/", "-", ":", "-", " ", "-").Replace(host)
	return fmt.Sprintf("axon-agent-trace-%s-%s.jsonl", host, now.Format("20060102"))
}

func openLog(path string) (*os.File, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
}

// LogPath 返回实际写入的审计文件路径，未开启时为空串。
func (t *Tracer) LogPath() string {
	if t == nil {
		return ""
	}
	return t.logPath
}

// Close 关闭审计文件。
func (t *Tracer) Close() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.logFile == nil {
		return nil
	}
	t.hasLog.Store(false)
	err := t.logFile.Close()
	t.logFile = nil
	return err
}

// Enabled 判断是否还有任何输出目标。
func (t *Tracer) Enabled() bool {
	if t == nil {
		return false
	}
	return t.out != nil || t.hasLog.Load()
}

// Notice 被控端自身的提示（监听、连接失败等），不进审计文件的 ev 流。
func (t *Tracer) Notice(format string, a ...any) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	msg := fmt.Sprintf(format, a...)
	t.consolef("%s[*] %s%s\n", ansiDim, msg, ansiReset)
}

// SessionOpen 会话开始。
func (t *Tracer) SessionOpen(sid int, peer, agentVer, hostname string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.st[sid] = &sessionStat{}
	t.consolef("\n%s┌─ 会话 #%d%s  %s  %s来自 %s%s\n",
		ansiCyan, sid, ansiReset, t.now().Format("2006-01-02 15:04:05"), ansiDim, peer, ansiReset)
	t.consolef("%s│  agent %s · 本机 %s%s\n", ansiDim, orDash(agentVer), orDash(hostname), ansiReset)
	t.mu.Unlock()
	t.emit(map[string]any{"ev": "session_open", "sid": sid, "peer": peer, "agent_ver": agentVer, "host": hostname})
}

// CtrlIdentity 控制端身份上报。
func (t *Tracer) CtrlIdentity(sid int, operator, host, ver string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.who[sid] = operator
	t.consolef("%s│  操作人 %s%s（axon %s，来自 %s）%s\n",
		ansiDim, ansiBold, orDash(operator), orDash(ver), orDash(host), ansiReset)
	t.mu.Unlock()
	t.emit(map[string]any{"ev": "ctrl_identity", "sid": sid, "operator": operator, "ctrl_host": host, "ctrl_ver": ver})
}

// Cmd 一条命令执行完成。
func (t *Tracer) Cmd(sid int, line string, exit int, out, errOut []byte, took time.Duration) {
	if t == nil {
		return
	}
	preview := previewLines(out, errOut, t.preview)

	t.mu.Lock()
	t.seq[sid]++
	seq := t.seq[sid]
	if s := t.st[sid]; s != nil {
		s.cmds++
	}
	t.consolef("%s├%s %s  %sCMD #%d%s  %s · %s · %s\n",
		ansiCyan, ansiReset,
		t.now().Format("15:04:05"),
		ansiBold, seq, ansiReset,
		t.exitText(exit), t.bytesText(out, errOut), tookText(took))
	t.consolef("%s│    $ %s%s\n", ansiDim, line, ansiReset)
	t.consolePreview(preview, out, errOut)
	t.mu.Unlock()

	t.emit(map[string]any{
		"ev": "cmd", "sid": sid, "seq": seq, "line": line, "exit": exit,
		"out_bytes": len(out), "err_bytes": len(errOut), "ms": took.Milliseconds(),
		"preview": strings.Join(preview, "\n"),
	})
}

// Script 一次脚本落盘执行完成。
func (t *Tracer) Script(sid int, name, interp string, size int, exit int, out, errOut []byte, took time.Duration) {
	if t == nil {
		return
	}
	preview := previewLines(out, errOut, t.preview)

	t.mu.Lock()
	t.seq[sid]++
	seq := t.seq[sid]
	if s := t.st[sid]; s != nil {
		s.scripts++
	}
	t.consolef("%s├%s %s  %sRUN #%d%s  %s · %s · %s\n",
		ansiCyan, ansiReset,
		t.now().Format("15:04:05"),
		ansiBold, seq, ansiReset,
		t.exitText(exit), t.bytesText(out, errOut), tookText(took))
	t.consolef("%s│    $ %s（%s，%s）%s\n", ansiDim, name, interp, progress.HumanBytes(uint64(size)), ansiReset)
	t.consolePreview(preview, out, errOut)
	t.mu.Unlock()

	t.emit(map[string]any{
		"ev": "script", "sid": sid, "seq": seq, "name": name, "interp": interp,
		"size": size, "exit": exit, "out_bytes": len(out), "err_bytes": len(errOut),
		"ms": took.Milliseconds(), "preview": strings.Join(preview, "\n"),
	})
}

// Cwd 工作目录切换。
func (t *Tracer) Cwd(sid int, from, to string, ok bool, msg string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if ok {
		t.consolef("%s├%s %s  %sCD%s  %s → %s\n", ansiCyan, ansiReset, t.now().Format("15:04:05"), ansiBold, ansiReset, from, to)
	} else {
		t.consolef("%s├%s %s  %sCD%s  %s  %s失败：%s%s\n", ansiCyan, ansiReset, t.now().Format("15:04:05"), ansiBold, ansiReset, from, ansiRed, msg, ansiReset)
	}
	t.mu.Unlock()
	t.emit(map[string]any{"ev": "cwd", "sid": sid, "from": from, "to": to, "ok": ok, "msg": msg})
}

// Upload 控制端上传文件到本机。
func (t *Tracer) Upload(sid int, dest string, nbytes int64, resumed uint64, took time.Duration, ok bool, msg string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if s := t.st[sid]; s != nil && ok {
		s.ups++
	}
	state := t.okText(ok)
	extra := ""
	if resumed > 0 {
		extra = fmt.Sprintf("，续传自 %s", progress.HumanBytes(resumed))
	}
	t.consolef("%s├%s %s  %sUP%s    %s  (%s · %s%s)  %s\n",
		ansiCyan, ansiReset, t.now().Format("15:04:05"), ansiBold, ansiReset,
		state, progress.HumanBytes(uint64(nbytes)), tookText(took), extra, orDetail(dest, msg))
	t.mu.Unlock()
	t.emit(map[string]any{
		"ev": "upload", "sid": sid, "dest": dest, "bytes": nbytes, "resumed": resumed,
		"ms": took.Milliseconds(), "ok": ok, "msg": msg,
	})
}

// Download 控制端从本机下载文件。
func (t *Tracer) Download(sid int, path string, nbytes int64, took time.Duration, ok bool, msg string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if s := t.st[sid]; s != nil && ok {
		s.downs++
	}
	t.consolef("%s├%s %s  %sDOWN%s  %s  (%s · %s)  %s\n",
		ansiCyan, ansiReset, t.now().Format("15:04:05"), ansiBold, ansiReset,
		t.okText(ok), progress.HumanBytes(uint64(nbytes)), tookText(took), orDetail(path, msg))
	t.mu.Unlock()
	t.emit(map[string]any{
		"ev": "download", "sid": sid, "path": path, "bytes": nbytes,
		"ms": took.Milliseconds(), "ok": ok, "msg": msg,
	})
}

// Heartbeat 记录一次心跳（只计数，不打控制台，避免 15 秒一条刷屏）。
func (t *Tracer) Heartbeat(sid int) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.hb[sid]++
	t.mu.Unlock()
}

// SessionClose 会话结束。
func (t *Tracer) SessionClose(sid int, reason string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	hb := t.hb[sid]
	stat := t.st[sid]
	cmds, scripts, ups, downs := 0, 0, 0, 0
	if stat != nil {
		cmds, scripts, ups, downs = stat.cmds, stat.scripts, stat.ups, stat.downs
	}
	t.consolef("%s└─ %s  #%d 会话结束（%s）· 操作人 %s · 命令 %d · 脚本 %d · 上传 %d · 下载 %d · 心跳 %d%s\n",
		ansiCyan, t.now().Format("15:04:05"), sid, reason, orDash(t.who[sid]), cmds, scripts, ups, downs, hb, ansiReset)
	delete(t.st, sid)
	delete(t.seq, sid)
	delete(t.hb, sid)
	delete(t.who, sid)
	t.mu.Unlock()

	t.emit(map[string]any{
		"ev": "session_close", "sid": sid, "reason": reason,
		"cmds": cmds, "scripts": scripts, "uploads": ups, "downloads": downs, "heartbeats": hb,
	})
}

// GuardBlock 被防护规则拦截的操作（删除/覆盖/只读违规）。
func (t *Tracer) GuardBlock(sid int, mode, cmd, path, rule string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.consolef("%s├%s %s  %sBLOCK%s  %s  %s\n",
		ansiCyan, ansiReset, t.now().Format("15:04:05"), ansiBold, ansiReset, mode, rule)
	if cmd != "" {
		t.consolef("%s│    $ %s%s\n", ansiDim, cmd, ansiReset)
	}
	if path != "" {
		t.consolef("%s│    路径 %s%s\n", ansiDim, path, ansiReset)
	}
	t.mu.Unlock()
	t.emit(map[string]any{
		"ev": "guard_block", "sid": sid, "mode": mode, "cmd": cmd, "path": path, "rule": rule,
	})
}

// Error 协议或执行异常。
func (t *Tracer) Error(sid int, msg string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.consolef("%s├%s %s  %sERR%s  %s\n", ansiCyan, ansiReset, t.now().Format("15:04:05"), ansiBold, ansiReset, msg)
	t.mu.Unlock()
	t.emit(map[string]any{"ev": "error", "sid": sid, "msg": msg})
}

// ---- 内部 ----

func (t *Tracer) consolef(format string, a ...any) {
	if t.out == nil {
		return
	}
	s := fmt.Sprintf(format, a...)
	if !t.color {
		s = stripANSI(s)
	}
	_, _ = io.WriteString(t.out, s)
}

func (t *Tracer) consolePreview(lines []string, out, errOut []byte) {
	if t.out == nil || t.preview <= 0 || len(lines) == 0 {
		return
	}
	for _, l := range lines {
		t.consolef("%s│    %s%s\n", ansiDim, l, ansiReset)
	}
	more := countLines(out) + countLines(errOut) - len(lines)
	if more > 0 {
		t.consolef("%s│    …（还有 %d 行，未回显；完整内容见 JSONL）%s\n", ansiDim, more, ansiReset)
	}
}

func (t *Tracer) emit(kv map[string]any) {
	if !t.hasLog.Load() {
		return
	}
	kv["ts"] = t.now().Format(time.RFC3339)
	line, err := json.Marshal(kv)
	if err != nil {
		return
	}
	line = append(line, '\n')
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.logFile == nil {
		return
	}
	_, _ = t.logFile.Write(line)
}

func (t *Tracer) exitText(exit int) string {
	switch {
	case exit == 0:
		return ansiGreen + "exit 0" + ansiReset
	case exit < 0:
		return ansiRed + fmt.Sprintf("exit %d", exit) + ansiReset
	default:
		return ansiYellow + fmt.Sprintf("exit %d", exit) + ansiReset
	}
}

func (t *Tracer) okText(ok bool) string {
	if ok {
		return ansiGreen + "✓" + ansiReset + " 完成"
	}
	return ansiRed + "✗" + ansiReset + " 失败"
}

func (t *Tracer) bytesText(out, errOut []byte) string {
	if len(errOut) == 0 {
		return progress.HumanBytes(uint64(len(out)))
	}
	return fmt.Sprintf("%s（stderr %s）", progress.HumanBytes(uint64(len(out))), progress.HumanBytes(uint64(len(errOut))))
}

func tookText(d time.Duration) string {
	if d < time.Millisecond {
		return "<1 ms"
	}
	return fmt.Sprintf("%d ms", d.Milliseconds())
}

func orDash(s string) string {
	if s == "" {
		return "?"
	}
	return s
}

func orDetail(path, msg string) string {
	if msg == "" {
		return path
	}
	return path + "  " + msg
}

// previewLines O(n) 单次扫描取前 n 行输出用于回显，stderr 行加 "! " 前缀。
// 避免对 4 MiB 输出执行整块 strings.Split。
func previewLines(out, errOut []byte, n int) []string {
	if n <= 0 {
		return nil
	}
	lines := make([]string, 0, n)
	lines = appendHeadLines(lines, out, "", n)
	if len(lines) < n {
		lines = appendHeadLines(lines, errOut, "! ", n)
	}
	return lines
}

func appendHeadLines(dst []string, b []byte, prefix string, limit int) []string {
	if len(b) == 0 || len(dst) >= limit {
		return dst
	}
	if b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	for len(dst) < limit {
		idx := bytes.IndexByte(b, '\n')
		var line []byte
		if idx < 0 {
			line = b
		} else {
			line = b[:idx]
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if prefix != "" {
			dst = append(dst, prefix+string(line))
		} else {
			dst = append(dst, string(line))
		}
		if idx < 0 {
			break
		}
		b = b[idx+1:]
	}
	return dst
}

// countLines O(N) 零分配统计行数。
func countLines(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	if b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	return bytes.Count(b, []byte{'\n'}) + 1
}

// stripANSI 在非终端输出时去掉颜色控制符。
func stripANSI(s string) string {
	if !strings.Contains(s, "\x1b[") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b {
			j := i + 1
			for j < len(s) && s[j] != 'm' {
				j++
			}
			i = j
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
