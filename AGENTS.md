# AGENTS.md — Axon 工程约束与开发指南

本目录**自包含**：源码、文档与构建脚本均不引用仓库外路径，可整体复制到任意路径使用。

仅用于已获授权的资产自查与安全验证。

---

## 目录结构与分层

```text
axon/
├── cmd/axon/                入口：参数解析、环境变量密钥、信号退出与四模式分发
│   ├── main.go
│   ├── agent_flags.go
│   ├── agent_mode_windows.go
│   └── agent_mode_other.go
├── internal/
│   ├── transport/           可选 X25519+HMAC-SHA256+AES-256-GCM 传输加密与 IP/CIDR 白名单
│   ├── proto/               缓冲帧编解码、载荷打包、总帧长保护、流式 SHA-256
│   ├── hello/               环境画像与控制端身份（collect_windows.go 仅 Windows）
│   ├── winutil/             Win32 编码转换、参数转义、Job Object 进程树清理、终端检测
│   ├── progress/            传输进度条与字节格式化（HumanBytes 唯一实现）
│   ├── emit/                控制端输出抽象（人类可读 / JSONL / 审计日志）
│   ├── trace/               被控端执行明细（控制台渲染 + JSONL 审计）
│   ├── guard/               误删防护（guard.go 策略 / parse.go 词法 / path.go 路径归一化）
│   ├── session/             单连接会话封装、断点续传、在线校验、忙信号刷新
│   ├── agent/               目标机执行端（仅 Windows：agent.go / exec.go / transfer.go）
│   └── controller/          控制端调度（controller.go / commands.go）
├── target/                  构建产物（不入库）与排查输出 target/artifacts/
├── docs/                    历史设计方案与排查记录
├── README.md                English README（默认）
├── README_zh.md             简体中文文档
├── CHANGELOG.md             版本变更日志
├── SKILL.md                 面向 AI Agent 的操作手册
└── go.mod                   Go 1.20+，零外部依赖
```

**单向依赖约束**：`transport` / `proto` / `winutil` / `hello` / `progress` / `emit` 是底层包；`trace` 可依赖 `progress`；`guard` 保持独立无业务依赖；`session` 依赖 `proto` / `hello` / `progress`；`agent` 依赖 `proto` / `transport` / `hello` / `winutil` / `guard` / `trace`；`controller` 依赖 `session` / `transport` / `proto` / `hello` / `emit` / `winutil`；`cmd/axon` 仅负责装配。禁止底层反向引用上层。

---

## 构建与校验

```powershell
$v = '0.4.0'
$d = (Get-Date -Format 'yyyyMMdd')

# Windows 10 / 11 / Server 2016+
go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_windows_amd64.exe" ./cmd/axon

# Windows 7 / 8 / Server 2008 R2 / 2012 R2：必须使用 Go 1.20.x（amd64 与 386 均需降级）
# 原因：Go 1.21+ PE 子系统版本为 10.0，Go 1.24+ 额外依赖 ProcessPrng，旧系统加载器会直接拒绝
$env:GOROOT = '<GO120_ROOT>'
$env:GOOS   = 'windows'
$go120 = Join-Path $env:GOROOT 'bin\go.exe'
$env:GOARCH = 'amd64'; & $go120 build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_windows_amd64_compat2012r2.exe" ./cmd/axon
$env:GOARCH = '386';   & $go120 build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_windows_386.exe" ./cmd/axon
Remove-Item Env:\GOARCH, Env:\GOOS, Env:\GOROOT

# macOS / Linux 控制端（交叉编译前务必确认已清理 GOROOT）
$env:GOOS = 'darwin'
$env:GOARCH = 'arm64'; go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_macos_arm64" ./cmd/axon
$env:GOARCH = 'amd64'; go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_macos_amd64" ./cmd/axon
$env:GOOS = 'linux'
$env:GOARCH = 'amd64'; go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_linux_amd64" ./cmd/axon
Remove-Item Env:\GOOS, Env:\GOARCH
```

```powershell
# 全量单测（全部使用内存管道或临时目录，不监听真实端口）
go test -count=1 ./...

# 跨平台类型与构建校验
go vet ./...
$env:GOOS = 'darwin'; $env:GOARCH = 'arm64'; go vet ./...; go build ./...
$env:GOOS = 'linux';  $env:GOARCH = 'amd64'; go vet ./...; go build ./...
Remove-Item Env:\GOOS, Env:\GOARCH
```

---

## 改代码约定

1. **零外部依赖与 Go 1.20 基线**：`go.mod` 维持 `go 1.20` 且不引入第三方依赖，保证兼容 Win7/2012 R2 降级构建与离线编译。
2. **协议对称与常量集中**：消息类型常量只定义在 `internal/proto/proto.go`；新增帧类型须同步修改 `proto.go`、对端处理分支与 `README.md` 协议表。改既有载荷字段须升版本并说明兼容边界。
3. **版本线约束**：版本常量位于 `cmd/axon/main.go`（当前 `0.4.0`），保持 `0.x` 版本线以避免与历史扁平目录 `1.x` 产物冲突（`supportsCtrlHello` 依赖此约束）。
4. **严格跨平台隔离**：控制端路径（`controller` / `session` / `proto` / `transport` / `emit` / `progress` / `trace`）禁止引用 `internal/agent` 或 Win32 符号。改完必跑 `GOOS=darwin` / `GOOS=linux` 的 `go vet` 与 `go build`。
5. **输出编码统一**：目标机侧新增命令输出路径必须经过 `winutil.DecodeToUTF8`。
6. **审计与防护同步**：
   - 新增 trace 事件须成对更新 `internal/trace/trace.go`、`internal/agent/agent.go` 与文档，JSONL 只追加字段不改旧字段名。
   - 修改 `internal/guard` 规则、解析或路径归一化须在 `guard_test.go` 同步补测；拦截须返回 `guard.ExitBlocked`（`-2`）并写 `guard_block` 事件。
7. **测试不占真实端口**：单元与端到端测试统一使用 `net.Pipe()` 与 `t.TempDir()`，禁止在 `go test` 中绑定真实 TCP 端口。
8. **严禁硬编码私有信息**：代码、单测与文档中不得出现真实本机绝对路径、个人用户名、真实主机名、口令或 Token。

---

## 产物与文档约定

- **构建产物**：统一输出到 `target/`，格式 `axon_v<X.Y.Z>_<YYYYMMDD>_<平台>_<架构>[.exe]`，不入库。
- **排查产物**：放入 `target/artifacts/`，不入库；传输中断残留的 `.part` 文件不入库。
- **变更记录**：发版变更写入根目录 `CHANGELOG.md`；架构方案与专项排查记录写入 `docs/<YYYYMMDD>-<主题>-v<X.Y.Z>-<类型>.md`。
- **禁止破坏性 Git 操作**：不使用 `git reset --hard`、`git checkout -- .` 或 `git clean -fdx`。
