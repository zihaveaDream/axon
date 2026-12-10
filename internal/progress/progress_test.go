package progress

import (
	"bytes"
	"strings"
	"testing"
)

func TestHumanBytes(t *testing.T) {
	cases := map[uint64]string{
		0:          "0 B",
		512:        "512 B",
		1024:       "1.0 KB",
		1536:       "1.5 KB",
		1048576:    "1.0 MB",
		2684354560: "2.5 GB",
	}
	for in, want := range cases {
		if got := HumanBytes(in); got != want {
			t.Errorf("HumanBytes(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestProgressSetDoneStartsFromOffset(t *testing.T) {
	var buf bytes.Buffer
	p := NewProgress(&buf, "x", 1000, true)
	p.SetDone(250)
	last := buf.String()
	if i := strings.LastIndex(last, "\r"); i >= 0 {
		last = last[i+1:]
	}
	if !strings.Contains(last, "25%") {
		t.Errorf("SetDone(250/1000) 应显示 25%%，实际: %q", last)
	}
	if !strings.Contains(last, "250 B/1000 B") {
		t.Errorf("SetDone 后应显示已传字节，实际: %q", last)
	}
}

func TestProgressSilentWhenNotTTY(t *testing.T) {
	var buf bytes.Buffer
	p := NewProgress(&buf, "x", 100, false)
	p.Add(50)
	p.Done()
	if buf.Len() != 0 {
		t.Errorf("非 tty 时不应输出，实际: %q", buf.String())
	}
}

func TestProgressRendersAndFinishes(t *testing.T) {
	var buf bytes.Buffer
	p := NewProgress(&buf, "x", 1000, true)
	p.Add(500)
	p.Done()
	out := buf.String()

	if !strings.Contains(out, "100%") {
		t.Errorf("Done 后应显示 100%%，实际: %q", out)
	}
	if !strings.Contains(out, "1000 B/1000 B") {
		t.Errorf("应显示完整字节数，实际: %q", out)
	}
	if !strings.Contains(out, "\r") {
		t.Errorf("进度条应以 \\r 重绘，实际: %q", out)
	}
	if !strings.HasSuffix(out, "\n") {
		t.Errorf("Done 后应换行，实际: %q", out)
	}
	last := out
	if i := strings.LastIndex(out, "\r"); i >= 0 {
		last = out[i+1:]
	}
	if got := strings.Count(last, "/s"); got != 1 {
		t.Errorf("最后一帧应只出现一次速度字段，实际 %d 次: %q", got, last)
	}
}

func TestProgressBarWidth(t *testing.T) {
	var buf bytes.Buffer
	p := NewProgress(&buf, "x", 100, true)
	p.done = 50
	p.draw(true)
	line := buf.String()
	if i := strings.LastIndex(line, "\r"); i >= 0 {
		line = line[i+1:]
	}
	open := strings.Index(line, "[")
	close := strings.Index(line, "]")
	if open < 0 || close < 0 {
		t.Fatalf("未找到进度条括号: %q", line)
	}
	bar := line[open+1 : close]
	if len(bar) != progressBarWidth {
		t.Errorf("进度条宽度应为 %d，实际 %d: %q", progressBarWidth, len(bar), bar)
	}
	if strings.Count(bar, "#") != progressBarWidth/2 {
		t.Errorf("50%% 时应填充一半: %q", bar)
	}
}
