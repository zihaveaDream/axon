package main

// agentFlags 承载 agent / bind 两种模式的入参。
// 定义在入口层，避免非 Windows 平台引用 Windows 专用的 agent.Options。
type agentFlags struct {
	Mode       string
	Bind       string
	Server     string
	Port       int
	Once       bool
	Retry      int
	CmdTimeout int
	MaxOutput  int
	NoScripts  bool
	Checksum   bool
	Secret     string
	Allow      []string
	Version    string
	// 被控端执行明细（-trace / -trace-output / -trace-log）。
	Trace        bool
	TracePreview int
	TraceLog     string
	// 误删防护（-guard / -readonly / -protect / -no-backup）。
	Guard    bool
	ReadOnly bool
	Protect  []string
	NoBackup bool
}
