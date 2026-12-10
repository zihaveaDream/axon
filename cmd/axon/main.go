package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"axon/internal/controller"
	"axon/internal/winutil"
)

const version = "0.4.0"

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ", ") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	var execLines stringList
	var protectDirs stringList
	var allowList stringList

	mode := flag.String("mode", "listen", "运行模式：listen（控制端监听）| agent（目标机反向连出）| bind（目标机监听）| connect（控制端主动连入）")
	port := flag.Int("port", 4444, "端口（四种模式共用）")
	bind := flag.String("bind", "0.0.0.0", "listen / bind 模式：监听地址")
	server := flag.String("server", "", "agent / connect 模式：对端 IP 或主机名")
	secret := flag.String("secret", "", "传输加密与双向认证预共享密钥（留空则读取环境变量 AXON_SECRET；均为空时走明文兼容模式）")
	flag.Var(&allowList, "allow", "listen / bind 模式：允许连入的来源 IP 或 CIDR（支持逗号分隔或重复传入）")

	once := flag.Bool("once", false, "agent 模式：只连一次，断开即退出")
	retry := flag.Int("retry", 5, "agent 模式：断线重连间隔（秒）")
	cmdTimeout := flag.Int("cmd-timeout", 0, "agent / bind 模式：单条命令超时（秒），0 表示不限制")
	noScripts := flag.Bool("no-scripts", false, "agent / bind 模式：禁用 !run 脚本落盘执行")
	maxOutput := flag.Int("max-output", 4<<20, "agent / bind 模式：命令输出超过该字节数时落盘并只回提示，0 表示不限制")
	traceOn := flag.Bool("trace", true, "agent / bind 模式：在被控端打印控制端执行明细（默认开）")
	tracePreview := flag.Int("trace-output", 10, "agent / bind 模式：每条命令/脚本回显多少行输出，0 表示只打字节数")
	traceLog := flag.String("trace-log", "", "agent / bind 模式：明细 JSONL 路径，空串用默认文件名，off 关闭文件")
	guardOn := flag.Bool("guard", true, "agent / bind 模式：删除/覆盖预检，命中受保护目录则拒绝执行")
	readOnly := flag.Bool("readonly", false, "agent / bind 模式：只读硬模式，仅放行只读命令，禁用脚本与上传")
	noBackup := flag.Bool("no-backup", false, "agent / bind 模式：上传覆盖时不备份原文件（默认备份）")
	flag.Var(&protectDirs, "protect", "agent / bind 模式：额外保护的目录前缀，可重复")

	outDir := flag.String("out-dir", ".", "listen / connect 模式：下载文件保存目录")
	heartbeat := flag.Int("heartbeat", 15, "listen / connect 模式：心跳间隔（秒），0 关闭")
	hbTimeout := flag.Int("hb-timeout", 5, "listen / connect 模式：心跳无应答超时（秒）")
	readTimeout := flag.Int("read-timeout", 300, "listen / connect 模式：单次读超时（秒），agent 发忙信号会刷新")
	checksum := flag.Bool("checksum", false, "传输时校验 SHA-256（两端都开启才生效）")
	jsonOut := flag.Bool("json", false, "listen / connect 模式：输出单行 JSON，便于程序解析")
	logPath := flag.String("log", "", "listen / connect 模式：审计日志文件（JSONL，追加写入）")
	operator := flag.String("operator", "", "listen / connect 模式：上报给被控端的操作人标识，空串用 用户@主机")

	showVersion := flag.Bool("version", false, "打印版本")
	flag.Var(&execLines, "exec", "listen / connect 模式：非交互执行一条指令（可重复）")
	execFile := flag.String("exec-file", "", "listen / connect 模式：从文件读取指令，一行一条，# 开头为注释")
	flag.Parse()

	if *showVersion {
		fmt.Printf("axon %s\n", version)
		return
	}

	// 支持通过环境变量 AXON_SECRET 传入密钥，避免密钥暴露在进程命令行参数中。
	effectiveSecret := *secret
	if effectiveSecret == "" {
		effectiveSecret = os.Getenv("AXON_SECRET")
	}

	// 非交互模式下把 -exec-file 的内容追加到 -exec 之后
	if *execFile != "" {
		extra, err := loadExecFile(*execFile)
		if err != nil {
			fatal(fmt.Errorf("读取 -exec-file 失败: %w", err))
		}
		execLines = append(execLines, extra...)
	}

	origCP := winutil.EnableUTF8Console()
	defer winutil.RestoreConsoleCP(origCP)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	copts := controller.Options{
		Exec:        execLines,
		Heartbeat:   *heartbeat,
		HBTimeout:   *hbTimeout,
		ReadTimeout: *readTimeout,
		Checksum:    *checksum,
		JSON:        *jsonOut,
		LogPath:     *logPath,
		Secret:      effectiveSecret,
		Allow:       allowList,
		Operator:    *operator,
		Version:     version,
	}
	var runErr error
	switch *mode {
	case "listen":
		runErr = controller.RunListen(ctx, *bind, *port, *outDir, copts)
	case "connect":
		if *server == "" {
			runErr = fmt.Errorf("connect 模式必须指定 -server")
		} else {
			runErr = controller.RunConnect(ctx, *server, *port, *outDir, copts)
		}
	case "agent", "bind":
		runErr = runAgentMode(ctx, agentFlags{
			Mode:         *mode,
			Bind:         *bind,
			Server:       *server,
			Port:         *port,
			Once:         *once,
			Retry:        *retry,
			CmdTimeout:   *cmdTimeout,
			MaxOutput:    *maxOutput,
			NoScripts:    *noScripts,
			Checksum:     *checksum,
			Secret:       effectiveSecret,
			Allow:        allowList,
			Version:      version,
			Trace:        *traceOn,
			TracePreview: *tracePreview,
			TraceLog:     *traceLog,
			Guard:        *guardOn,
			ReadOnly:     *readOnly,
			Protect:      protectDirs,
			NoBackup:     *noBackup,
		})
	default:
		runErr = fmt.Errorf("未知 -mode: %s（可选 listen / agent / bind / connect）", *mode)
	}
	if runErr != nil {
		// 先恢复控制台代码页再退出，避免 os.Exit 跳过 defer。
		winutil.RestoreConsoleCP(origCP)
		fatal(runErr)
	}
}

// loadExecFile 读取指令文件：一行一条，跳过空行与 # 注释，容忍 UTF-8 BOM。
func loadExecFile(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, nil
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "错误:", err)
	os.Exit(1)
}
