package progress

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// Progress 文件传输进度条。
// tty 为 false 时完全不输出（避免往日志/重定向里灌 \r）。
type Progress struct {
	w        io.Writer
	tty      bool
	label    string
	total    uint64
	done     uint64
	started  time.Time
	lastDraw time.Time
	lastLen  int
	finished bool
}

const progressBarWidth = 26

func NewProgress(w io.Writer, label string, total uint64, tty bool) *Progress {
	if !tty {
		return &Progress{tty: false}
	}
	p := &Progress{
		w:       w,
		tty:     true,
		label:   label,
		total:   total,
		started: time.Now(),
	}
	p.draw(false)
	return p
}

// SetDone 设置已完成的起始量（续传时从已存在的偏移开始，避免进度条从 0 跳）。
func (p *Progress) SetDone(n uint64) {
	if p == nil || !p.tty || p.finished {
		return
	}
	p.done = n
	p.draw(false)
}

// Add 累加已传输字节，按时间节流重绘。
func (p *Progress) Add(n int) {
	if p == nil || !p.tty || p.finished {
		return
	}
	p.done += uint64(n)
	if time.Since(p.lastDraw) < 120*time.Millisecond && p.done < p.total {
		return
	}
	p.draw(false)
}

// Done 收尾：补满进度并换行。
func (p *Progress) Done() {
	if p == nil || !p.tty || p.finished {
		return
	}
	p.finished = true
	if p.total > 0 && p.done < p.total {
		p.done = p.total
	}
	p.draw(true)
	fmt.Fprintln(p.w)
}

func (p *Progress) draw(final bool) {
	pct := 100
	if p.total > 0 {
		pct = int(p.done * 100 / p.total)
		if pct > 100 {
			pct = 100
		}
	}

	filled := progressBarWidth
	if p.total > 0 {
		filled = int(uint64(progressBarWidth) * p.done / p.total)
	}
	if filled > progressBarWidth {
		filled = progressBarWidth
	}
	bar := strings.Repeat("#", filled) + strings.Repeat("-", progressBarWidth-filled)

	elapsed := time.Since(p.started).Seconds()
	var speed uint64
	if elapsed > 0.05 {
		speed = uint64(float64(p.done) / elapsed)
	}

	line := fmt.Sprintf("[%s] %3d%%  %s/%s  %s/s",
		bar, pct, HumanBytes(p.done), HumanBytes(p.total), HumanBytes(speed))
	if !final {
		// 用空格覆盖上一次更长的那行，避免残留字符
		if pad := p.lastLen - len(line); pad > 0 {
			line += strings.Repeat(" ", pad)
		}
	}
	if p.lastLen < len(line) {
		p.lastLen = len(line)
	}
	fmt.Fprintf(p.w, "\r%s", line)
	if final {
		fmt.Fprint(p.w, "        ")
	}
	p.lastDraw = time.Now()
}

func HumanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}
