package controller

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"axon/internal/proto"
	"axon/internal/session"
)

const helpText = `命令说明
  <任意命令>                      在 agent 上执行（cmd.exe /C）
  ps: <PowerShell 命令>           改用 PowerShell 执行（复杂命令建议用 !run）
  !run <本地脚本>                 把 .ps1/.cmd 传到目标机落盘执行，绕开命令行长度与策略拦截
  !grep <模式> <远端文件>         在目标机用 findstr 过滤文件内容
  !cd <目录>                      切换 agent 工作目录（不带参数显示当前目录）
  !upload <本地文件> [远端路径]    上传到 agent，支持断点续传
  !download <远端文件> [本地目录]  从 agent 下载，支持断点续传
  !sessions                       列出所有会话
  !use <编号>                     切换当前会话
  !all <命令>                     对所有存活会话并发执行（不含文件传输）
  !exit                           结束当前会话并让该 agent 退出
  !help                           显示本说明
  !quit                           关闭控制端并断开所有会话
说明：每条命令是独立进程，目录请用 !cd 切换。`

func (ctl *controller) dispatch(line string) error {
	switch {
	case line == "!help" || line == "help":
		ctl.em.Info("%s\n", helpText)
		return nil
	case line == "!sessions" || line == "!ls":
		ctl.listSessions()
		return nil
	case line == "!quit":
		return errQuit
	case line == "!use" || strings.HasPrefix(line, "!use ") || strings.HasPrefix(line, "!s "):
		arg := strings.TrimPrefix(strings.TrimPrefix(line, "!use"), "!s ")
		return ctl.useSession(strings.TrimSpace(arg))
	case line == "!all":
		return errors.New("用法: !all <命令>")
	case strings.HasPrefix(line, "!all "):
		ctl.runAll(strings.TrimSpace(line[len("!all "):]))
		return nil
	case line == "!run" || strings.HasPrefix(line, "!run "):
		return ctl.doRunScript(strings.TrimSpace(strings.TrimPrefix(line, "!run")))
	case line == "!grep" || strings.HasPrefix(line, "!grep "):
		return ctl.doGrep(strings.TrimSpace(strings.TrimPrefix(line, "!grep")))
	case line == "!cd" || strings.HasPrefix(line, "!cd "):
		return ctl.doCwd(strings.TrimSpace(strings.TrimPrefix(line, "!cd")))
	case line == "!upload" || strings.HasPrefix(line, "!upload ") || line == "!put" || strings.HasPrefix(line, "!put "):
		arg := strings.TrimPrefix(strings.TrimPrefix(line, "!upload"), "!put")
		return ctl.doUpload(strings.TrimSpace(arg))
	case line == "!download" || strings.HasPrefix(line, "!download ") || line == "!get" || strings.HasPrefix(line, "!get "):
		arg := strings.TrimPrefix(strings.TrimPrefix(line, "!download"), "!get")
		return ctl.doDownload(strings.TrimSpace(arg))
	case line == "!exit" || line == "exit":
		return ctl.doExit()
	}

	s := ctl.currentSession()
	if s == nil {
		return errors.New("没有可用会话，等待 agent 连入")
	}
	res, err := s.Cmd(line)
	ctl.printCmdResult(ctl.tty, s, line, res, err)
	return nil
}

func (ctl *controller) listSessions() {
	alive := ctl.aliveSessions()
	if len(alive) == 0 {
		ctl.em.Info("（没有存活会话）\n")
		ctl.em.Event("sessions", map[string]any{"count": 0, "sessions": []any{}})
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%-4s %-18s %-22s %-14s %-9s %-22s %s\n",
		"编号", "主机", "用户", "来源地址", "权限", "工作目录", "最近活动")
	list := make([]any, 0, len(alive))
	for _, s := range alive {
		mark := " "
		if s == ctl.current {
			mark = "*"
		}
		role := "标准"
		if s.Hello != nil && s.Hello.Elevated {
			role = "管理员"
		} else if s.Hello == nil || s.Hello.Integrity == "" {
			role = "未知"
		}
		fmt.Fprintf(&b, "%s%-3d %-18s %-22s %-14s %-9s %-22s %s\n",
			mark, s.ID, hostOf(s), userOf(s), s.Peer, role, s.GetCwd(),
			time.Since(s.LastUsed()).Truncate(time.Second).String()+" 前")
		list = append(list, s.KV())
	}
	ctl.em.Info("%s", b.String())
	ctl.em.Event("sessions", map[string]any{"count": len(alive), "sessions": list})
}

func (ctl *controller) useSession(arg string) error {
	if arg == "" {
		return errors.New("用法: !use <编号>")
	}
	id, err := strconv.Atoi(arg)
	if err != nil {
		return fmt.Errorf("编号不是数字: %s", arg)
	}
	for _, s := range ctl.aliveSessions() {
		if s.ID == id {
			ctl.current = s
			ctl.em.Info("[*] 当前会话 #%d %s（%s）\n", s.ID, hostOf(s), userOf(s))
			return nil
		}
	}
	return fmt.Errorf("没有编号为 %d 的存活会话", id)
}

func (ctl *controller) runAll(cmdline string) {
	alive := ctl.aliveSessions()
	if len(alive) == 0 {
		ctl.em.ErrInfo("[!] 没有可用会话\n")
		return
	}
	multi := len(alive) > 1
	var wg sync.WaitGroup
	for _, s := range alive {
		wg.Add(1)
		go func(s *session.Session) {
			defer wg.Done()
			res, err := s.Cmd(cmdline)
			ctl.printCmdResult(multi, s, cmdline, res, err)
		}(s)
	}
	wg.Wait()
}

func (ctl *controller) doCwd(target string) error {
	s := ctl.currentSession()
	if s == nil {
		return errors.New("没有可用会话，等待 agent 连入")
	}
	dir, err := s.SetCwd(target)
	if err != nil {
		return err
	}
	ctl.em.Info("[cwd] %s\n", dir)
	ctl.em.Event("cwd", map[string]any{"id": s.ID, "cwd": dir})
	return nil
}

// doRunScript 把本地脚本通过协议发给 agent 落盘执行。
func (ctl *controller) doRunScript(args string) error {
	parts := splitArgs(args)
	if len(parts) == 0 {
		return errors.New("用法: !run <本地 .ps1 / .cmd 文件>")
	}
	path := parts[0]
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("读取脚本失败: %w", err)
	}
	if len(data)+1 > proto.MaxFrame {
		return fmt.Errorf("脚本过大（%d 字节），超过单帧上限 %d 字节", len(data), proto.MaxFrame-1)
	}
	interp := proto.InterpPowerShell
	switch strings.ToLower(filepath.Ext(path)) {
	case ".cmd", ".bat":
		interp = proto.InterpCmd
	}
	s := ctl.currentSession()
	if s == nil {
		return errors.New("没有可用会话，等待 agent 连入")
	}
	res, err := s.RunScript(interp, data)
	ctl.printCmdResult(ctl.tty, s, "!run "+filepath.Base(path), res, err)
	return nil
}

// buildGrepCmd 构造安全的 findstr 命令，拒绝含 cmd 注入字符的参数。
func buildGrepCmd(pattern, remote string) (string, error) {
	if strings.ContainsAny(pattern, "\r\n\x00") || strings.ContainsAny(remote, "\"&|<>^%\r\n\x00") {
		return "", errors.New("!grep 参数含非法控制或 shell 注入字符")
	}
	if strings.ContainsAny(pattern, "&|<>^%") {
		return "", errors.New("!grep 模式含 cmd 元字符（& | < > ^ %），请改用 ps: Select-String 或 !run")
	}
	safePat := strings.ReplaceAll(pattern, `"`, `\"`)
	return `findstr /N /R /C:"` + safePat + `" "` + remote + `"`, nil
}

// doGrep 在目标机用 findstr 过滤，避免把大文件整个拉回来。
func (ctl *controller) doGrep(args string) error {
	parts := splitArgs(args)
	if len(parts) < 2 {
		return errors.New("用法: !grep <模式> <远端文件>")
	}
	pattern := parts[0]
	remote := strings.Join(parts[1:], " ")
	line, err := buildGrepCmd(pattern, remote)
	if err != nil {
		return err
	}
	s := ctl.currentSession()
	if s == nil {
		return errors.New("没有可用会话，等待 agent 连入")
	}
	res, err := s.Cmd(line)
	ctl.printCmdResult(ctl.tty, s, line, res, err)
	return nil
}

func (ctl *controller) doUpload(args string) error {
	parts := splitArgs(args)
	if len(parts) == 0 {
		return errors.New("用法: !upload <本地文件> [远端路径]")
	}
	s := ctl.currentSession()
	if s == nil {
		return errors.New("没有可用会话，等待 agent 连入")
	}
	local := parts[0]
	remote := ""
	if len(parts) > 1 {
		remote = parts[1]
	}
	start := time.Now()
	msg, err := s.Upload(local, remote, ctl.tty)
	if err != nil {
		return err
	}
	ctl.em.Info("[+] %s\n", msg)
	ctl.em.Event("upload", map[string]any{
		"id": s.ID, "local": local, "remote": remote,
		"msg": msg, "elapsed_ms": time.Since(start).Milliseconds(),
	})
	return nil
}

func (ctl *controller) doDownload(args string) error {
	parts := splitArgs(args)
	if len(parts) == 0 {
		return errors.New("用法: !download <远端文件> [本地目录]")
	}
	s := ctl.currentSession()
	if s == nil {
		return errors.New("没有可用会话，等待 agent 连入")
	}
	outDir := ctl.outDir
	if len(parts) > 1 {
		outDir = parts[1]
	}
	start := time.Now()
	msg, err := s.Download(parts[0], outDir, ctl.tty)
	if err != nil {
		return err
	}
	ctl.em.Info("[+] 已保存 %s\n", msg)
	ctl.em.Event("download", map[string]any{
		"id": s.ID, "remote": parts[0], "msg": msg,
		"elapsed_ms": time.Since(start).Milliseconds(),
	})
	return nil
}

func (ctl *controller) doExit() error {
	s := ctl.currentSession()
	if s == nil {
		return errors.New("没有可用会话")
	}
	res, err := s.Cmd(proto.ExitCommand)
	if err == nil {
		ctl.em.Raw(res.Out, os.Stdout)
	}
	s.Close()
	ctl.removeSession(s)
	ctl.em.Info("[-] 会话 #%d 已关闭\n", s.ID)
	ctl.em.Event("session_down", map[string]any{"id": s.ID, "host": hostOf(s), "reason": "exit"})
	return nil
}

func (ctl *controller) printCmdResult(withPrefix bool, s *session.Session, line string, res session.CmdResult, err error) {
	if err != nil {
		kv := map[string]any{"ok": false, "line": line, "error": err.Error()}
		for k, v := range s.KV() {
			kv[k] = v
		}
		ctl.em.Event("cmd_result", kv)
		if !ctl.em.JSONMode() {
			if s != nil {
				ctl.em.ErrInfo("[!] %s: %v\n", s.Desc(), err)
			} else {
				ctl.em.ErrInfo("[!] %v\n", err)
			}
		}
		return
	}
	kv := map[string]any{
		"ok":     true,
		"line":   line,
		"exit":   res.Exit,
		"stdout": string(res.Out),
		"stderr": string(res.Err),
	}
	for k, v := range s.KV() {
		kv[k] = v
	}
	ctl.em.Event("cmd_result", kv)
	if ctl.em.JSONMode() {
		return
	}
	if withPrefix && s != nil {
		ctl.em.Info("[#%d %s]\n", s.ID, hostOf(s))
	}
	ctl.em.Raw(res.Out, os.Stdout)
	ctl.em.Raw(res.Err, os.Stderr)
	if res.Exit != 0 {
		ctl.em.Info("[exit %d]\n", res.Exit)
	}
}

// splitArgs 按空格切分，支持双引号包裹含空格的路径。
func splitArgs(s string) []string {
	var args []string
	var cur strings.Builder
	inQuote := false
	for _, r := range s {
		switch {
		case r == '"':
			inQuote = !inQuote
		case (r == ' ' || r == '\t') && !inQuote:
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}
