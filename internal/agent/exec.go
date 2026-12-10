//go:build windows

package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"axon/internal/proto"
	"axon/internal/winutil"
)

// spillCollector 有界内存输出收集器：
// stdout + stderr 合计不超过 maxOutput 时驻留内存；一旦超过阈值，立刻落盘到临时文件，
// 后续字节直接流式刷盘，防止大输出（如百 MB 日志）撑爆目标机或 32 位进程内存。
type spillCollector struct {
	mu      sync.Mutex
	limit   int
	outBuf  bytes.Buffer
	errBuf  bytes.Buffer
	spilled bool
	file    *os.File
	bw      *bufio.Writer
	path    string
	total   int64
	lastErr error
}

func newSpillCollector(limit int) *spillCollector {
	return &spillCollector{limit: limit}
}

func (sc *spillCollector) stdoutWriter() *streamWriter { return &streamWriter{sc: sc, isErr: false} }
func (sc *spillCollector) stderrWriter() *streamWriter { return &streamWriter{sc: sc, isErr: true} }

type streamWriter struct {
	sc    *spillCollector
	isErr bool
}

func (w *streamWriter) Write(p []byte) (int, error) {
	return w.sc.write(p, w.isErr)
}

func (sc *spillCollector) write(p []byte, isErr bool) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	sc.mu.Lock()
	defer sc.mu.Unlock()

	if !sc.spilled {
		nextTotal := sc.outBuf.Len() + sc.errBuf.Len() + len(p)
		if sc.limit > 0 && nextTotal > sc.limit {
			if err := sc.spillLocked(); err != nil {
				// 创建落盘文件失败时退回截断保底，避免 OOM
				sc.lastErr = err
				return len(p), nil
			}
		} else {
			if isErr {
				sc.errBuf.Write(p)
			} else {
				sc.outBuf.Write(p)
			}
			sc.total += int64(len(p))
			return len(p), nil
		}
	}

	// 已落盘：直接流式写入临时文件（保持 O(1) 内存）
	if sc.bw != nil {
		if _, err := sc.bw.Write(p); err != nil {
			sc.lastErr = err
		}
	}
	sc.total += int64(len(p))
	return len(p), nil
}

func (sc *spillCollector) spillLocked() error {
	f, err := os.CreateTemp("", "axon-out-*.txt")
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(f, 64<<10)
	if sc.outBuf.Len() > 0 {
		if _, err := bw.Write(winutil.DecodeToUTF8(sc.outBuf.Bytes())); err != nil {
			f.Close()
			_ = os.Remove(f.Name())
			return err
		}
	}
	if sc.errBuf.Len() > 0 {
		if sc.outBuf.Len() > 0 {
			_, _ = bw.WriteString("\n--- stderr ---\n")
		}
		if _, err := bw.Write(winutil.DecodeToUTF8(sc.errBuf.Bytes())); err != nil {
			f.Close()
			_ = os.Remove(f.Name())
			return err
		}
	}
	sc.outBuf.Reset()
	sc.errBuf.Reset()
	sc.file = f
	sc.bw = bw
	sc.path = f.Name()
	sc.spilled = true
	return nil
}

func (sc *spillCollector) finish() (spilled bool, path string, total int64, out, errOut []byte) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if sc.spilled {
		if sc.bw != nil {
			_ = sc.bw.Flush()
		}
		if sc.file != nil {
			_ = sc.file.Close()
			sc.file = nil
		}
		return true, sc.path, sc.total, nil, nil
	}
	return false, "", sc.total, winutil.DecodeToUTF8(sc.outBuf.Bytes()), winutil.DecodeToUTF8(sc.errBuf.Bytes())
}

// execCommand 执行一条命令。ps: 前缀走 PowerShell，其余走 cmd.exe /C。
func execCommand(parentCtx context.Context, c *proto.Conn, st *state, cmdline string) (int, []byte, []byte) {
	trimmed := strings.TrimSpace(cmdline)
	lower := strings.ToLower(trimmed)

	var exe, fullLine string
	if strings.HasPrefix(lower, "ps:") {
		exe = "powershell.exe"
		fullLine = "powershell.exe -NoProfile -NonInteractive -Command " + winutil.EscapeArg(strings.TrimSpace(trimmed[3:]))
	} else {
		exe = winutil.Comspec()
		fullLine = exe + " /C " + cmdline
	}

	return runProcess(parentCtx, c, st.cwd, exe, fullLine, st.cmdTimeout, st.maxOutput)
}

// runProcess 起子进程执行命令。
//   - 使用 Windows Job Object（JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE）确保超时/取消时递归清理整个进程树
//   - 使用 spillCollector 控制内存上限，超限时自动落盘
//   - 执行期间每 busyInterval 向控制端发 proto.MsgBusy 刷新读超时
func runProcess(parentCtx context.Context, c *proto.Conn, cwd, exe, fullLine string, timeoutSec, maxOutput int) (int, []byte, []byte) {
	ctx := parentCtx
	if ctx == nil {
		ctx = context.Background()
	}
	var cancel context.CancelFunc
	if timeoutSec > 0 {
		ctx, cancel = context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	} else {
		ctx, cancel = context.WithCancel(ctx)
	}
	defer cancel()

	collector := newSpillCollector(maxOutput)
	cmd := exec.CommandContext(ctx, exe)
	// CmdLine 直给完整命令行，避免 os/exec 对 & | > < 等 cmd 语法做引号转义。
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:       fullLine,
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
	if cwd != "" {
		cmd.Dir = cwd
	}
	cmd.Stdout = collector.stdoutWriter()
	cmd.Stderr = collector.stderrWriter()
	// 防止子进程被杀后孤儿孙进程继续占用管道导致 Wait 永久阻塞。
	cmd.WaitDelay = 2 * time.Second

	stop := make(chan struct{})
	tickerDone := make(chan struct{})
	go func() {
		defer close(tickerDone)
		if c == nil {
			return
		}
		t := time.NewTicker(busyInterval)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if err := c.Send(proto.MsgBusy, nil); err != nil {
					return
				}
			}
		}
	}()

	var runErr error
	job, _ := winutil.NewKillOnCloseJob()
	if job != nil {
		defer job.Close()
	}

	if err := cmd.Start(); err != nil {
		runErr = err
	} else {
		if job != nil && cmd.Process != nil {
			_ = job.AssignPID(cmd.Process.Pid)
		}
		watchDone := make(chan struct{})
		if job != nil {
			go func() {
				select {
				case <-ctx.Done():
					job.Terminate(1)
				case <-watchDone:
				}
			}()
		}
		runErr = cmd.Wait()
		close(watchDone)
	}

	// 先确保心跳 goroutine 退出，再让调用方写 CmdResp。
	close(stop)
	<-tickerDone

	spilled, spillPath, total, out, errOut := collector.finish()

	exit := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			exit = ee.ExitCode()
		} else if !errors.Is(runErr, exec.ErrWaitDelay) {
			exit = -1
			errOut = append(errOut, []byte(runErr.Error()+"\n")...)
		}
	}
	if ctx.Err() == context.DeadlineExceeded {
		errOut = append(errOut, []byte(fmt.Sprintf("\n[命令超时 %d 秒，已强制终止进程树]\n", timeoutSec))...)
		exit = -1
	}

	if spilled {
		hint := fmt.Sprintf("[输出 %d 字节超过上限 %d，已写入 %s]\n[用 !download 取回，或用 !grep <模式> 在目标机过滤]\n",
			total, maxOutput, spillPath)
		return exit, []byte(hint), errOut
	}
	return exit, out, errOut
}

// scriptRun 一次脚本执行的明细，供被控端 trace 使用。
type scriptRun struct {
	interp string
	name   string
	size   int
	exit   int
	out    []byte
	errOut []byte
	took   time.Duration
}

// agentRunScript 把控制端发来的脚本落到临时文件再执行，
// 避免把长脚本塞进命令行触发 EDR/SRP 的命令行拦截。
func agentRunScript(ctx context.Context, c *proto.Conn, st *state, body []byte) (scriptRun, error) {
	interp, script, err := proto.UnpackRunScript(body)
	if err != nil {
		return scriptRun{interp: "unknown", exit: -1}, c.Send(proto.MsgCmdResp, proto.PackCmdResp(-1, nil, []byte(err.Error())))
	}

	interpName, ext := "PowerShell", ".ps1"
	if interp == proto.InterpCmd {
		interpName, ext = "cmd", ".cmd"
	}
	res := scriptRun{interp: interpName, size: len(script), exit: -1}

	if st.noScripts {
		return res, c.Send(proto.MsgCmdResp, proto.PackCmdResp(-1, nil, []byte("agent 以 -no-scripts 启动，脚本执行已禁用")))
	}

	// PowerShell 5.1 会把无 BOM 的 UTF-8 脚本按 ANSI/GBK 解码导致中文截断；
	// 若上传的 .ps1 是合法 UTF-8 且缺少 BOM，落盘时自动补齐 UTF-8 BOM。
	toWrite := script
	if interp != proto.InterpCmd && len(script) > 0 && !bytes.HasPrefix(script, []byte{0xEF, 0xBB, 0xBF}) && utf8.Valid(script) {
		toWrite = make([]byte, 3+len(script))
		copy(toWrite, []byte{0xEF, 0xBB, 0xBF})
		copy(toWrite[3:], script)
	}

	f, err := os.CreateTemp("", "axon-*"+ext)
	if err != nil {
		return res, c.Send(proto.MsgCmdResp, proto.PackCmdResp(-1, nil, []byte("创建临时脚本失败: "+err.Error())))
	}
	path := f.Name()
	res.name = filepath.Base(path)
	if _, err := f.Write(toWrite); err != nil {
		f.Close()
		_ = os.Remove(path)
		return res, c.Send(proto.MsgCmdResp, proto.PackCmdResp(-1, nil, []byte("写入临时脚本失败: "+err.Error())))
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return res, c.Send(proto.MsgCmdResp, proto.PackCmdResp(-1, nil, []byte("关闭临时脚本失败: "+err.Error())))
	}
	defer os.Remove(path)

	var exe, fullLine string
	if interp == proto.InterpCmd {
		exe = winutil.Comspec()
		fullLine = exe + " /C \"" + path + "\""
	} else {
		exe = "powershell.exe"
		fullLine = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" + path + "\""
	}

	start := time.Now()
	exit, out, errOut := runProcess(ctx, c, st.cwd, exe, fullLine, st.cmdTimeout, st.maxOutput)
	res.took, res.exit, res.out, res.errOut = time.Since(start), exit, out, errOut

	return res, c.Send(proto.MsgCmdResp, proto.PackCmdResp(exit, out, errOut))
}
