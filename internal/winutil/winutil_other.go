//go:build !windows

package winutil

import "os"

// EnableUTF8Console 非 Windows 平台没有输出代码页概念，返回 0 表示无需恢复。
func EnableUTF8Console() uint32 { return 0 }

// RestoreConsoleCP 对应空实现。
func RestoreConsoleCP(uint32) {}

// IsTerminal 用字符设备标志判断。macOS / Linux 的 tty 与 pty 都是 ModeCharDevice，
// 管道与重定向文件不是，所以进度条在 -json 或重定向到文件时不刷屏。
func IsTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
