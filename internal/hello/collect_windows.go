//go:build windows

package hello

import (
	"os"
	"runtime"
	"time"

	"axon/internal/winutil"
)

// Collect 采集本机环境画像。只有 Windows 目标机需要采集，
// 控制端（含 macOS）只消费报告里的结构体。
func Collect(cwd, agentVer string) *HelloInfo {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}
	elev := winutil.IsElevated()
	integrity := "Medium"
	if elev {
		integrity = "High"
	}
	osName, osBuild := winutil.OSInfo()
	return &HelloInfo{
		Host:      host,
		User:      os.Getenv("USERNAME"),
		Domain:    os.Getenv("USERDOMAIN"),
		Cwd:       cwd,
		OS:        osName,
		OSBuild:   osBuild,
		Arch:      runtime.GOARCH,
		Elevated:  elev,
		Integrity: integrity,
		PID:       os.Getpid(),
		LocalTime: time.Now().Format("2006-01-02 15:04:05"),
		BootTime:  winutil.BootTime(),
		AgentVer:  agentVer,
	}
}
