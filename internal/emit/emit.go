package emit

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Emitter 统一控制端输出。
//   - 人类可读：Info / ErrInfo 直接打印
//   - 结构化：Event 在 -json 模式输出单行 JSON，同时写入 -log 审计文件
//
// 两种模式共用一把锁，保证多会话并发时不撕裂。
type Emitter struct {
	jsonMode bool
	logFile  *os.File
	stdout   io.Writer
	stderr   io.Writer
	mu       sync.Mutex
}

func New(jsonMode bool, logPath string) (*Emitter, error) {
	e := &Emitter{
		jsonMode: jsonMode,
		stdout:   os.Stdout,
		stderr:   os.Stderr,
	}
	if logPath != "" {
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, fmt.Errorf("打开审计日志失败: %w", err)
		}
		e.logFile = f
	}
	return e, nil
}

func (e *Emitter) Close() {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.logFile != nil {
		_ = e.logFile.Close()
		e.logFile = nil
	}
}

// JSONMode 表示当前是否为 -json 模式，人类可读输出需要跳过的调用点用它判断。
func (e *Emitter) JSONMode() bool { return e != nil && e.jsonMode }

// Info 人类可读输出；-json 模式下静默，避免污染 JSON 流。
func (e *Emitter) Info(format string, a ...any) {
	if e == nil || e.jsonMode {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	_, _ = fmt.Fprintf(e.stdout, format, a...)
}

func (e *Emitter) ErrInfo(format string, a ...any) {
	if e == nil || e.jsonMode {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	_, _ = fmt.Fprintf(e.stderr, format, a...)
}

// Event 结构化事件。-json 模式打印到 stdout，有 -log 时追加写入审计日志。
func (e *Emitter) Event(ev string, kv map[string]any) {
	if e == nil {
		return
	}
	payload := make(map[string]any, len(kv)+2)
	for k, v := range kv {
		payload[k] = v
	}
	payload["ev"] = ev
	payload["ts"] = time.Now().Format(time.RFC3339)
	line, err := json.Marshal(payload)
	if err != nil {
		return
	}
	line = append(line, '\n')

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.logFile != nil {
		_, _ = e.logFile.Write(line)
	}
	if e.jsonMode {
		_, _ = e.stdout.Write(line)
	}
}

// Raw 在 human 模式下直接写原始字节（命令输出原样落屏），加锁避免多会话并发撕裂。
func (e *Emitter) Raw(b []byte, w io.Writer) {
	if e == nil || e.jsonMode || len(b) == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	_, _ = w.Write(b)
	if b[len(b)-1] != '\n' {
		_, _ = io.WriteString(w, "\n")
	}
}
