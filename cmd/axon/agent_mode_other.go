//go:build !windows

package main

import (
	"context"
	"fmt"
)

// runAgentMode 非 Windows 平台没有 cmd.exe / PowerShell，目标机侧两种模式不适用。
func runAgentMode(_ context.Context, f agentFlags) error {
	return fmt.Errorf("-mode %s 仅 Windows 可用；当前平台只能作控制端（-mode listen / -mode connect）", f.Mode)
}
