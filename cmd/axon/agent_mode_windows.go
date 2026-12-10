//go:build windows

package main

import (
	"context"
	"fmt"

	"axon/internal/agent"
)

// runAgentMode 分发目标机侧的两种模式；只有 Windows 有实现。
func runAgentMode(ctx context.Context, f agentFlags) error {
	opts := agent.Options{
		CmdTimeout:   f.CmdTimeout,
		NoScripts:    f.NoScripts,
		MaxOutput:    f.MaxOutput,
		Checksum:     f.Checksum,
		Secret:       f.Secret,
		Allow:        f.Allow,
		Version:      f.Version,
		Trace:        f.Trace,
		TracePreview: f.TracePreview,
		TraceLog:     f.TraceLog,
		Guard:        f.Guard,
		ReadOnly:     f.ReadOnly,
		Protect:      f.Protect,
		NoBackup:     f.NoBackup,
	}
	if f.Mode == "agent" {
		if f.Server == "" {
			return fmt.Errorf("agent 模式必须指定 -server")
		}
		agent.RunReverse(ctx, f.Server, f.Port, f.Once, f.Retry, opts)
		return nil
	}
	return agent.RunBind(ctx, f.Bind, f.Port, opts)
}
