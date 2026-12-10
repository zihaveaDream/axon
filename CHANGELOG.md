# Changelog

All notable changes to **Axon** will be documented in this file.

## [v0.4.0] - 2026-12-10

### Security / 安全性增强
- **可选前向安全传输加密（`-secret` / `AXON_SECRET`）**：新增零依赖 `internal/transport` 包，基于 Go 1.20+ 标准库实现 **X25519 临时密钥协商 + HMAC-SHA256 双向认证 + AES-256-GCM 流加密**（带单调序列号防重放与 10 秒握手超时）；未配置密钥时保持向后兼容，监听非回环地址且无密钥时自动告警。
- **来源 IP / CIDR 白名单（`-allow`）**：`listen` 与 `bind` 模式支持通过 `-allow` 限制允许连入的来源 IP 或网段（支持逗号分隔与重复传入），非白名单连接在握手前即拒绝。
- **防命令注入与目录穿越修复**：
  - 修复 `!grep` 拼接 `findstr` 命令行时的 Shell 注入风险，显式拦截 `& | < > ^ %` 与控制字符。
  - 修复 `session.Download` 在 macOS / Linux 控制端解析 Windows 路径文件名时可能产生的目录穿越问题（新增跨平台 `cleanRemoteBaseName` 清洗）。
  - 修复 `session.Download` 缺少接收字节数完整性校验导致截断文件静默落盘的问题。
- **误删防护引擎加固（`internal/guard`）**：
  - 补齐 `\\?\` / `\\.\` / `\??\` 扩展路径前缀剥离、`~` 与 `$HOME` 展开、以及 Windows 盘根相对路径（如 `\Windows\win.ini`）归一化。
  - 修复 `powershell -c "echo hi; ri ..."`、`cmd /c "echo y | del ..."` 及管道删除（`gci <protected> | ri`）绕过问题。
  - 收窄动词扫描位置至段首与 Shell 包装器之后，消除 `echo del ...`、`findstr Remove-Item ...` 等只读命令误杀；`-readonly` 补充拦截输入重定向 `<`。

### Architecture & Stability / 架构与稳定性
- **核心模块拆分**：
  - `internal/agent` 拆分为 `agent.go`（生命周期与调度）、`exec.go`（命令/脚本执行、溢写缓冲与 Job Object 清理）、`transfer.go`（文件收发与覆盖备份）。
  - `internal/controller` 拆分为 `controller.go`（事件循环与心跳）与 `commands.go`（命令分发与参数解析）。
  - `internal/guard` 拆分为 `guard.go`（规则与只读策略）、`parse.go`（词法与编码命令解析）、`path.go`（跨平台路径归一化）。
- **Windows 进程树清理与信号优雅退出**：
  - 命令执行接入 Windows Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）与 `WaitDelay`，超时或取消时递归终止全部子孙进程。
  - 入口统一接入 `signal.NotifyContext`，`Ctrl+C` 时优雅关闭监听与会话、落盘审计日志并恢复控制台代码页；修复 `agent.RunReverse` 直接 `os.Exit(0)` 跳过 `defer tr.Close()` 的问题。
- **并发数据竞争与缺陷修复**：
  - 修复 `session.Session` 中 `lastUsed` 与 `Cwd` 的并发读写竞争、`CloseGracefully` 在会话忙碌时阻塞等待的问题，以及 `acceptLoop` 在分配会话 ID 前发送身份帧导致日志记录 `id: 0` 的问题。
  - 修复 `controller.runInteractive` 每 15 秒心跳触发重复打印提示符刷屏的问题，以及 `runExec` 在监听关闭后可能永久挂起的问题。
  - 修复 `trace.consolef` 在非彩色模式下二次格式化引发的 `%s`/`%PATH%` 格式化字符串错误、缺失 `ansiReset` 颜色泄漏、`emit` 与 `Close` 的数据竞争，并复用 `progress.HumanBytes`。
  - 修复 `proto.PackCmdResp` 在 stdout 与 stderr 同时超大时总帧长越界导致断连的问题，以及 `winutil.BootTime` 在 32 位系统下的 49.7 天回绕问题。
  - 修复 `agentRecvFile` / `session.Upload` 传输中断时的协议帧失步问题；`.ps1` 落盘时自动补齐 UTF-8 BOM 消除 PowerShell 5.1 中文截断。

### Performance / 性能优化
- **帧缓冲合并与分块升级**：`proto.Conn` 引入 `128 KiB` 写缓冲与栈上 `[9]byte` 帧头，消除 `TCP_NODELAY` 下每帧拆包问题；文件分块提升至 `256 KiB`（完全兼容旧版 8 MiB 帧上限）。
- **有界内存大输出溢写**：新增 `spillCollector`，命令输出超过 `-max-output` 时即时流式落盘至 `%TEMP%\axon-out-*.txt`，不再先把数百 MB 全量缓存在内存中。
- **流式在线校验与 O(n) 预览**：上传/下载启用 `256 KiB` 磁盘写缓冲；从零开始传输时在线计算 SHA-256 免去二次全文件读盘；发送侧复用已打开文件句柄计算哈希；`trace` 预览与行数统计改为零整块拆分的单次扫描。

### Testing & Docs / 测试与文档
- 补全 `transport`、`proto`、`session`、`emit`、`winutil`、`agent` 端到端内存管道等单元测试（全量 10 个测试包通过）。
- 重构 `README.md`、`SKILL.md`、`AGENTS.md` 并新增 `CHANGELOG.md`，清除全部本机路径与私有主机名信息。

---

## [v0.3.0] - 2026-12-03

### Features / 新功能
- 新增 `internal/guard` 被控端三层误删防护：删除/覆盖动词与路径归一化预检（`-guard`）、上传覆盖前自动备份（`.bak.<YYYYMMDDHHMMSS>`）、只读硬模式（`-readonly`）与自定义保护目录（`-protect`）。
- 被控端明细新增 `BLOCK` 渲染与 `ev=guard_block` JSONL 事件，拦截统一返回退出码 `-2`。

---

## [v0.2.0] - 2026-12-03

### Features / 新功能
- 新增 `internal/trace` 被控端实时执行明细与 JSONL 审计日志（`-trace` / `-trace-output` / `-trace-log`）。
- 新增 `0x51 CtrlHello` 控制端操作人身份上报帧（`-operator`），按 `agent_version >= 0.2.0` 门控发送以兼容旧版。

---

## [v0.1.3] - 2026-12-03

### Features / 新功能
- 完成包化架构拆分，支持 macOS / Linux 交叉编译运行控制端（`listen` / `connect`）。
- 完善环境画像、并发多会话、执行期 `MsgBusy` 心跳保活、脚本落盘执行（`!run`）、断点续传与 SHA-256 校验。
