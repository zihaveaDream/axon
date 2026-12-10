<div align="center">

# Axon

**轻量、单文件、零依赖的跨平台 Windows 自动化运维与排查通道工具**

[English](README.md) | 简体中文

[![Version](https://img.shields.io/badge/version-v0.4.0-0052a8?style=flat-square)](CHANGELOG.md)
[![Go](https://img.shields.io/badge/Go-1.20%2B%20Zero--Deps-00ADD8?style=flat-square&logo=go&logoColor=white)](go.mod)
[![Crypto](https://img.shields.io/badge/Transport-X25519%20%2B%20AES--256--GCM-1f2937?style=flat-square)](#安全与防护)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-0078D6?style=flat-square)](#构建与验证)

[核心特点](#核心特点) · [架构与协议](#架构与协议) · [快速上手](#快速上手) · [功能与参数](#功能与参数) · [安全与防护](#安全与防护) · [构建与验证](#构建与验证) · [目录结构](#目录结构) · [常见问题](#常见问题)

</div>

---

**Axon** 是一款基于纯 Go 标准库构建的单文件运维与排查通道工具，单一可执行文件内置四种运行模式（正向 `bind` / `connect`、反向 `agent` / `listen`），面向批量巡检、授权取证与自动化脚本编排。目标机支持 **Windows 7 / Server 2008 R2 至 Windows 11 / Server 2022+**，控制端原生支持 **Windows / macOS / Linux**，无任何第三方依赖或运行时要求。

- 当前版本：`v0.4.0`（变更记录见 [CHANGELOG.md](CHANGELOG.md)）
- 面向 AI Agent 的速查操作手册见 [SKILL.md](SKILL.md)，开发与维护约定见 [AGENTS.md](AGENTS.md)
- **合规声明**：本工具仅用于已获明确授权的资产自查、系统排障与安全验证。

---

## 核心特点

- **单文件四模式，零依赖跨平台**：同一二进制覆盖正向与反向两种组网方向；全项目仅使用 Go 1.20+ 标准库，无 CGO / 第三方库负担，可单命令交叉编译 Windows（`amd64` / `386`）、macOS（`arm64` / `amd64`）与 Linux 控制端。
- **可选前向安全加密与来源白名单**：通过 `-secret`（或环境变量 `AXON_SECRET`）启用 **X25519 临时密钥协商 + HMAC-SHA256 双向认证 + AES-256-GCM 流加密**，防止明文泄露与未授权接入；配合 `-allow` 限制来源 IP / CIDR，未配置 `-secret` 且监听非回环地址时自动输出安全警告，同时保持向后兼容。
- **连接即画像，多会话并发调度**：目标机连入后自动上报主机名、域/用户、提权状态与完整性级别、系统版本与构建号、架构、工作目录与开机时间；控制端支持多会话管理（`!sessions` / `!use`）、并发群控（`!all`）以及空闲心跳 + 执行期 `MsgBusy` 续期机制。
- **有界内存大输出与进程树清理**：命令输出采用流式落盘缓冲，超出 `-max-output`（默认 `4 MiB`）时即时溢写至临时文件，避免大日志撑爆内存；命令超时或进程退出时通过 **Windows Job Object（`KILL_ON_JOB_CLOSE`）** 递归终止整个子进程树，彻底消除孤儿进程与管道挂起。
- **高吞吐断点续传与流式校验**：帧写入合并缓冲（`256 KiB` 分块 + `256 KiB` 磁盘缓冲），支持上传/下载 `.part` 断点续传、跨平台文件名防目录穿越清洗，以及从零传输时的**流式在线 SHA-256 校验**（省去落盘后二次全文件读盘）。
- **脚本落盘执行与编码自修复**：`!run` 将 `.ps1` / `.cmd` 整块传输至目标机临时文件执行并自动清理，避开复杂命令行触发的策略拦截与长度限制；落盘 `.ps1` 时自动为无 BOM 的合法 UTF-8 脚本补齐 UTF-8 BOM，解决 PowerShell 5.1 中文截断问题；输出统一经 `DecodeToUTF8` 处理（兼容 UTF-16 BOM / UTF-8 / 系统 OEM / ANSI 代码页）。
- **被控端透明审计与三层误删防护**：被控端默认开启实时执行明细与 JSONL 落盘（含控制端上报的操作人标识），并内置三层防手滑机制——命令/脚本高危动词与路径归一化预检、上传覆盖前自动时间戳备份（失败拒收）、以及 `-readonly` 只读硬模式。
- **面向脚本与 AI 的自动化接口**：支持 `-exec` / `-exec-file` 批处理执行、`-json` 单行结构化事件流与 `-log` 独立 JSONL 审计日志，方便被 CI、运维脚本或 AI Agent 直接驱动与复核。

---

## 架构与协议

### 分层架构

包依赖严格单向，控制端路径保持完全平台无关，Windows 专有能力通过 `*_windows.go` / `*_other.go` 构建标签隔离：

```mermaid
flowchart LR
    CLI["cmd/axon<br/>参数解析 / 信号控制 / 模式分发"]
    CTL["internal/controller<br/>会话调度 / 命令分发 / 心跳"]
    SESS["internal/session<br/>单连接状态 / 续传 / 忙信号"]
    AGENT["internal/agent (Windows)<br/>命令与脚本执行 / Job 清理 / 文件收发"]
    PROTO["internal/proto<br/>缓冲帧编解码 / 载荷打包"]
    TRANS["internal/transport<br/>X25519+AES-256-GCM / AllowList"]
    GUARD["internal/guard<br/>路径归一化 / 预检 / 只读白名单"]
    TRACE["internal/trace & emit<br/>控制台渲染 / JSONL 审计"]
    BASE["internal/hello & winutil & progress<br/>画像 / 编码转换 / 进度条"]

    CLI --> CTL
    CLI --> AGENT
    CTL --> SESS
    CTL --> TRANS
    CTL --> TRACE
    SESS --> PROTO
    SESS --> BASE
    AGENT --> PROTO
    AGENT --> TRANS
    AGENT --> GUARD
    AGENT --> TRACE
    AGENT --> BASE
```

### 线协议与时序

TCP 承载（启用 `-secret` 时先完成 `AXN1` 握手并套上 AES-256-GCM 记录层），应用帧格式固定为 `1 字节类型 + 8 字节大端长度 + 正文`，单帧上限 `8 MiB`：

| 类型 | 名称 | 方向 | 载荷格式 |
|---|---|---|---|
| `0x01` | `CmdReq` | 控制端 → agent | UTF-8 命令行 |
| `0x02` | `CmdResp` | agent → 控制端 | `exit(int32)` + `out{u32,len}` + `err{u32,len}` |
| `0x10` | `PullReq` | 控制端 → agent | UTF-8 远端路径 |
| `0x11` | `FileStart` | 双向 | `name{u32,len}` + `size(u64)` + `hashFlag(u8)` + `[sha256 32B]` |
| `0x12` | `FileChunk` | 双向 | 文件分块原始字节（默认 `256 KiB` / 块） |
| `0x13` | `FileEnd` | 双向 | 空 |
| `0x14` | `ResumeAck` | agent → 控制端 | `offset(u64)` |
| `0x15` | `ResumeReq` | 控制端 → agent | `offset(u64)` |
| `0x30` | `Status` | 双向 | `ok(u8)` + `msg{u32,len}` |
| `0x40` | `SetCwd` | 控制端 → agent | UTF-8 目标目录（空串为查询当前目录） |
| `0x50` | `Hello` | agent → 控制端 | JSON（`HelloInfo` 环境画像） |
| `0x51` | `CtrlHello` | 控制端 → agent | JSON（`CtrlInfo` 操作人身份，仅对 `0.2.0+` 发送） |
| `0x60` | `Ping` | 控制端 → agent | 空 |
| `0x61` | `Pong` | agent → 控制端 | 空 |
| `0x62` | `Busy` | agent → 控制端 | 空（长命令执行期间每 5 秒发送一次） |
| `0x70` | `RunScript` | 控制端 → agent | `interp(u8)` + 脚本文本 |

```mermaid
sequenceDiagram
    participant C as 控制端 (listen / connect)
    participant A as 目标机 (agent / bind)

    opt 启用 -secret / AXON_SECRET
        C->>A: X25519 Hello + Nonce
        A->>C: X25519 Hello + Nonce
        C->>A: HMAC-SHA256 ClientAuth
        A->>C: HMAC-SHA256 ServerAuth
        Note over C,A: 派生双向 AES-256-GCM 密钥与 IV
    end
    A->>C: 0x50 Hello (环境画像 JSON)
    C->>A: 0x51 CtrlHello (操作人身份 JSON, 0.2.0+)
    C->>A: 0x01 CmdReq / 0x70 RunScript
    loop 长命令每 5s
        A-->>C: 0x62 Busy (刷新控制端读超时)
    end
    A->>C: 0x02 CmdResp (exit + stdout + stderr)
```

- **上传时序**：`FileStart` → `ResumeAck` → `FileChunk...` → `FileEnd` → `Status`
- **下载时序**：`PullReq` → `FileStart` → `ResumeReq` → `FileChunk...` → `FileEnd`

---

## 快速上手

### 模式与平台分工

| 组网方向 | 目标机模式 | 控制端模式 | 适用场景 |
|---|---|---|---|
| **正向** | `-mode bind` | `-mode connect -server <目标IP>` | 控制端可直达目标端口、允许放行入站 |
| **反向** | `-mode agent -server <控制端IP>` | `-mode listen` | 目标机可主动出网、不希望开放目标入站端口 |

| 角色 | Windows | macOS / Linux |
|---|---|---|
| 控制端（`listen` / `connect`） | 支持 | 支持 |
| 目标机（`agent` / `bind`） | 支持 | 不支持（启动即报错退出） |

### 推荐方式：启用加密与来源白名单

推荐通过环境变量 `AXON_SECRET` 传递预共享密钥，避免密钥出现在进程命令行或命令历史中。

**正向连接（目标机监听，控制端连入）：**

```powershell
# 目标机（Windows）
$env:AXON_SECRET = 'replace-with-strong-secret'
.\axon.exe -mode bind -bind 0.0.0.0 -port 4444 -allow 10.0.0.0/24 -checksum
```

```powershell
# 控制端（Windows PowerShell）
$env:AXON_SECRET = 'replace-with-strong-secret'
.\axon.exe -mode connect -server <目标IP> -port 4444 -checksum -out-dir .\downloads
```

**反向连接（控制端监听，目标机回连）：**

```bash
# 控制端（macOS / Linux）
export AXON_SECRET='replace-with-strong-secret'
./axon -mode listen -port 4444 -allow 10.0.0.0/24 -out-dir ./downloads
```

```powershell
# 目标机（Windows）
$env:AXON_SECRET = 'replace-with-strong-secret'
.\axon.exe -mode agent -server <控制端IP> -port 4444
```

连接成功后控制端立即打印目标机画像：

```text
[+] 会话 #1 上线：workstation-01（CORP\alice，管理员(已提权)）Windows 11/Server2022+ 10.0.22631 | amd64
    工作目录 C:\Users\alice\Desktop
    对端 10.0.0.15:52344 | 本地时间 2026-12-10 10:00:00 | 开机 2026-12-08 09:15:00
```

### 非交互批处理与 JSON 自动化

```powershell
# 逐条传入指令并记录审计日志
.\axon.exe -mode connect -server <目标IP> -port 4444 -json -log .\audit.jsonl `
    -exec 'whoami' `
    -exec '!cd C:\Windows' `
    -exec 'ps: Get-Date'

# 从文件批量执行（一行一条，# 开头为注释，容忍 UTF-8 BOM）
.\axon.exe -mode connect -server <目标IP> -port 4444 -exec-file .\cmds.txt
```

macOS / Linux 下传入 `-exec` 时建议使用单引号包裹，避免 Shell 提前展开 `$`、`!` 与反引号：

```bash
./axon -mode connect -server <目标IP> -port 4444 -json -log ./audit.jsonl \
    -exec 'whoami' -exec 'ps: Get-Date' -exec '!cd C:\Windows'
```

---

## 功能与参数

### 通用与安全参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-mode` | `listen` | 运行模式：`listen` / `agent` / `bind` / `connect` |
| `-port` | `4444` | 通信端口（四种模式共用） |
| `-bind` | `0.0.0.0` | `listen` / `bind` 模式监听地址 |
| `-server` | — | `agent` / `connect` 模式对端 IP 或主机名 |
| `-secret` | 空 | 传输加密与双向认证预共享密钥；留空时自动读取 `AXON_SECRET`，均为空时走明文兼容模式 |
| `-allow` | 不限 | `listen` / `bind` 模式允许连入的来源 IP / CIDR（支持逗号分隔或重复传入） |
| `-checksum` | `false` | 传输文件时校验 SHA-256（两端均开启生效） |
| `-version` | `false` | 打印当前版本号并退出 |

### 目标机参数（`agent` / `bind`）

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-once` | `false` | 仅 `agent`：只连接一次，断开即退出 |
| `-retry` | `5` | 仅 `agent`：断线重连间隔（秒） |
| `-cmd-timeout` | `0` | 单条命令超时秒数，`0` 表示不限制；超时后自动终止整个子进程树 |
| `-no-scripts` | `false` | 禁用 `!run` 脚本落盘执行 |
| `-max-output` | `4 MiB` | 命令输出超过阈值时即时流式落盘并仅返回路径提示，`0` 表示不限制 |
| `-trace` | `true` | 在被控端控制台打印实时执行明细 |
| `-trace-output` | `10` | 每条命令/脚本回显的最大输出行数，`0` 表示仅显示字节数 |
| `-trace-log` | 默认文件 | 被控端明细 JSONL 路径；空串用默认文件名，`off` 关闭落盘 |
| `-guard` | `true` | 开启删除/覆盖预检，命中受保护目录拒绝执行（退出码 `-2`） |
| `-protect` | 内置集合 | 额外保护的目录前缀（可重复传入） |
| `-readonly` | `false` | 只读硬模式：仅放行白名单只读命令，禁用脚本与上传 |
| `-no-backup` | `false` | 上传覆盖目标文件时跳过自动备份（默认自动备份） |

### 控制端参数（`listen` / `connect`）

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-out-dir` | `.` | `!download` 默认本地保存目录 |
| `-heartbeat` | `15` | 空闲会话心跳探测间隔（秒），`0` 关闭 |
| `-hb-timeout` | `5` | 单次心跳无应答超时秒数 |
| `-read-timeout` | `300` | 单次读超时秒数（目标机发送 `MsgBusy` 时自动刷新） |
| `-json` | `false` | 以单行 JSONL 格式输出所有事件，便于程序或 AI 解析 |
| `-log` | 空 | 独立追加写入 JSONL 审计日志（关闭 `-json` 时同样生效） |
| `-operator` | `用户@主机` | 上报给被控端展示的操作人标识（仅用于审计展示，不作鉴权依据） |
| `-exec` | — | 非交互执行单条指令（可重复传入） |
| `-exec-file` | — | 从文件读取指令列表（追加在 `-exec` 之后） |

### 交互命令速查

| 命令 | 说明 |
|---|---|
| `<任意命令>` | 通过 `cmd.exe /C` 执行 |
| `ps: <命令>` | 通过 `powershell.exe -NoProfile -NonInteractive -Command` 执行 |
| `!run <本地脚本>` | 将 `.ps1` / `.cmd` / `.bat` 传至目标机临时落盘执行并清理 |
| `!grep <模式> <远端文件>` | 在目标机通过 `findstr` 过滤文件内容（含注入字符校验） |
| `!cd [目录]` | 切换远端工作目录；不带参数时查询当前目录 |
| `!upload <本地> [远端]` | 上传文件（别名 `!put`），支持 `.part` 断点续传与覆盖备份 |
| `!download <远端> [本地目录]` | 下载文件（别名 `!get`），支持 `.part` 断点续传与路径清洗 |
| `!sessions` | 列出所有存活会话及权限、工作目录、最近活动时间（别名 `!ls`） |
| `!use <编号>` | 切换当前活动会话（别名 `!s <编号>`） |
| `!all <命令>` | 对所有存活会话并发执行命令 |
| `!exit` | 结束当前会话并通知对端退出 |
| `!quit` | 优雅关闭控制端并断开全部会话 |
| `!help` | 显示内置命令帮助 |

### 控制端 JSONL 事件流

`-json` 与 `-log` 输出统一的每行单条 JSON 事件，固定包含 `ev` 与 `ts` 字段：

```json
{"ev":"session_up","id":1,"host":"workstation-01","user":"CORP\\alice","elevated":true,"integrity":"High","os":"Windows 11/Server2022+","arch":"amd64","cwd":"C:\\Users\\alice","ts":"2026-12-10T10:00:00+08:00"}
{"ev":"cmd_result","ok":true,"line":"whoami","exit":0,"stdout":"corp\\alice\r\n","stderr":"","id":1,"ts":"2026-12-10T10:00:01+08:00"}
```

事件类型包括：`listen`、`session_up`、`ctrl_identity`、`ctrl_identity_skipped`、`session_down`、`cmd_result`、`cwd`、`upload`、`download`、`sessions`、`warning`、`error`、`shutdown`。

---

## 安全与防护

### 1. 传输加密与来源准入

- **加密握手**：指定 `-secret` 或 `AXON_SECRET` 后，每次新建 TCP 连接均使用全新的临时 X25519 密钥对与 16 字节随机 Nonce 完成双向 HMAC-SHA256 认证，并派生独立方向的 AES-256-GCM 密钥与基 IV，每条记录绑定递增 64 位序列号作为 AAD 与 Nonce 掩码，具备前向安全、防篡改与防重放能力。
- **来源白名单**：在 `listen` / `bind` 侧使用 `-allow 10.0.0.0/24` 或 `-allow 127.0.0.1,10.1.2.3`，非白名单来源在握手前即被直接断开并记录告警。
- **兼容策略**：两端均不设置 `-secret` 时保持明文帧协议，可与历史版本互通；若监听在 `0.0.0.0` 等非回环地址且未启用 `-secret`，启动时会显式打印安全告警。

### 2. 被控端透明执行明细（默认开启）

目标机侧默认在控制台实时渲染并同步写入 `axon-agent-trace-<主机名>-<YYYYMMDD>.jsonl`（当前目录不可写时自动回退至 `%TEMP%`）：

```text
┌─ 会话 #1  2026-12-10 10:05:11  来自 10.0.0.5:61975
│  agent 0.4.0 · 本机 workstation-01
│  操作人 alice@ctrl-host（axon 0.4.0，来自 ctrl-host）
├ 10:05:12  CMD #1  exit 0 · 22 B · 142 ms
│    $ whoami
│    workstation-01\alice
├ 10:05:12  UP    ✓ 完成  (1.2 KB · 2 ms)  C:\Work\probe.ps1
├ 10:05:12  CD  C:\Work → C:\Windows
└─ 10:05:15  #1 会话结束（收到 !exit）· 操作人 alice@ctrl-host · 命令 1 · 脚本 0 · 上传 1 · 下载 0 · 心跳 0
```

- 心跳仅累计计数，不刷屏；彩色输出仅在真实终端启用，重定向至文件/管道时自动剥离 ANSI 转义序列。
- JSONL 事件覆盖 `session_open`、`ctrl_identity`、`cmd`、`script`、`cwd`、`upload`、`download`、`guard_block`、`error`、`session_close`。

### 3. 三层误删防护（默认开启）

| 防护层 | 开关 | 触发机制与行为 |
|---|---|---|
| **第 1 层：命令与脚本预检** | `-guard`（默认开） | 对 `del`/`rd`/`rm`/`move`/`ren`/`format`/`cipher /w`/`robocopy /mir\|/purge` 及 PowerShell `Remove-Item`/`ri`/`Clear-Content`/`clc`/`Set-Content`/`sc`/`Out-File`/`Move-Item`/`mi` 等高危动词、单 `>` 覆盖重定向、管道删除与 `-EncodedCommand` 解码明文做路径归一化比对（展开 `%VAR%` / `$env:VAR` / `~` / `$HOME`，剥离 `\\?\` 扩展前缀，解析相对路径与盘根相对路径），命中保护目录、盘符根或 `cd` 混拼时拒绝执行（退出码 `-2`） |
| **第 2 层：上传覆盖自动备份** | 默认开（`-no-backup` 关闭） | 目标文件已存在时，先重命名为 `<原名>.bak.<YYYYMMDDHHMMSS>`（同秒重名自动递增 `-1`…`-9`）；若备份失败则直接拒收，绝不覆盖原文件 |
| **第 3 层：只读硬模式** | `-readonly`（默认关） | 仅放行只读命令白名单，禁止一切 Shell 拼接与重定向元字符（`& && \|\| \| > >> < ; \` $()` 与换行），全局禁用 `!run` 与 `!upload` |

默认受保护目录：`%USERPROFILE%\Desktop`、`Documents`、`Pictures`、`Downloads` 与 `C:\Windows`，可通过 `-protect` 追加任意目录前缀。

> **安全边界说明**：命令预检属于防手滑的启发式防护，无法阻止变量拼接、外部程序内部删除等刻意绕过手段。对关键主机需要强隔离时，请结合操作系统的受限账户、NTFS 只读权限与卷影副本（VSS）。

---

## 构建与验证

### 环境要求

- **Go 工具链**：`Go 1.20+`（零外部依赖，支持完全离线编译）
- **Windows 10 / 11 / Server 2016+ 目标机**：使用任意最新 Go（如 Go 1.27+）直接编译
- **Windows 7 / 8 / Server 2008 R2 / 2012 R2 目标机**：**必须使用 Go 1.20.x 编译（包含 `amd64` 与 `386`）**。Go 1.21+ 编译的 PE 子系统版本为 `10.0`，且 Go 1.24+ 运行时依赖 `bcryptprimitives.dll!ProcessPrng`，在 Server 2012 R2（NT 6.3）上会被系统加载器直接拒绝。

### 构建命令

产物统一输出至 `target/`，命名格式 `axon_v<版本>_<YYYYMMDD>_<平台>_<架构>[.exe]`：

```powershell
$v = '0.4.0'
$d = (Get-Date -Format 'yyyyMMdd')

# 1. Windows 10 / 11 / Server 2016+（当前系统 Go）
go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_windows_amd64.exe" ./cmd/axon

# 2. Windows 7 / Server 2008 R2 / 2012 R2 兼容版（需本机准备 Go 1.20.x，替换 <GO120_ROOT>）
$env:GOROOT = '<GO120_ROOT>'
$env:GOOS   = 'windows'
$go120 = Join-Path $env:GOROOT 'bin\go.exe'
$env:GOARCH = 'amd64'; & $go120 build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_windows_amd64_compat2012r2.exe" ./cmd/axon
$env:GOARCH = '386';   & $go120 build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_windows_386.exe" ./cmd/axon
Remove-Item Env:\GOARCH, Env:\GOOS, Env:\GOROOT

# 3. macOS / Linux 控制端（交叉编译，需确保已清理上方 GOROOT）
$env:GOOS = 'darwin'
$env:GOARCH = 'arm64'; go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_macos_arm64" ./cmd/axon
$env:GOARCH = 'amd64'; go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_macos_amd64" ./cmd/axon
$env:GOOS = 'linux'
$env:GOARCH = 'amd64'; go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_linux_amd64" ./cmd/axon
Remove-Item Env:\GOOS, Env:\GOARCH
```

### 单元测试与跨平台校验

```powershell
# 运行全部 10 个测试包的单元与内存管道端到端测试（不占用真实端口）
go test -count=1 ./...

# 跨平台静态检查与编译校验
go vet ./...
$env:GOOS = 'darwin'; $env:GOARCH = 'arm64'; go vet ./...; go build ./...
$env:GOOS = 'linux';  $env:GOARCH = 'amd64'; go vet ./...; go build ./...
Remove-Item Env:\GOOS, Env:\GOARCH
```

### 本地端到端验证

```powershell
# 终端 1：模拟目标机
$env:AXON_SECRET = 'dev-test-key'
.\target\axon.exe -mode bind -bind 127.0.0.1 -port 4599 -allow 127.0.0.1 -checksum -max-output 1000

# 终端 2：控制端
$env:AXON_SECRET = 'dev-test-key'
.\target\axon.exe -mode connect -server 127.0.0.1 -port 4599 -checksum `
    -exec 'whoami' `
    -exec '!cd C:\Windows' `
    -exec 'dir' `
    -exec '!grep localhost C:\Windows\System32\drivers\etc\hosts'
```

---

## 目录结构

```text
axon/
├── cmd/axon/
│   ├── main.go                 入口：参数解析、环境变量密钥读取、信号优雅退出与模式分发
│   ├── agent_flags.go          目标机模式入参载体（平台无关）
│   ├── agent_mode_windows.go   Windows 目标机模式分发
│   └── agent_mode_other.go     非 Windows 平台目标机模式报错兜底
├── internal/
│   ├── transport/              X25519 + HMAC-SHA256 + AES-256-GCM 传输加密与 IP/CIDR 白名单
│   ├── proto/                  带缓冲帧编解码、载荷打包、总帧长保护与流式 SHA-256
│   ├── hello/                  环境画像与控制端身份编解码（collect_windows.go 仅 Windows）
│   ├── winutil/                Win32 编码解码、参数转义、Job Object 进程树管理、终端检测
│   ├── guard/                  误删防护：策略引擎（guard.go）、词法解析（parse.go）、路径归一化（path.go）
│   ├── agent/                  Windows 目标机：会话循环（agent.go）、执行与溢写（exec.go）、传输与备份（transfer.go）
│   ├── session/                控制端单连接会话、原子状态、断点续传、在线校验与忙信号处理
│   ├── controller/             控制端事件循环、心跳探测（controller.go）与交互命令分发（commands.go）
│   ├── emit/                   控制端统一输出抽象（人类可读 / JSONL / 审计日志）
│   ├── trace/                  被控端执行明细控制台渲染与 JSONL 审计
│   └── progress/               终端传输进度条与字节格式化
├── docs/                       历史设计方案与排查记录
├── target/                     构建产物（不入库）与排查输出 artifacts/
├── go.mod                      Go 模块声明（go 1.20，零外部依赖）
├── README.md                   English README（默认展示）
├── README_zh.md                简体中文说明文档
├── CHANGELOG.md                版本变更记录
├── SKILL.md                    面向 AI Agent 的操作手册
└── AGENTS.md                   开发、构建与产物规范
```

---

## 常见问题

| 问题 / 现象 | 原因与处理方式 |
|---|---|
| **Windows Server 2012 R2 上双击无反应 / 无法执行** | 使用了 Go 1.21+ 编译 `amd64` 产物（PE 子系统 10.0）。改用 Go 1.20.x 重新编译 `amd64` 或 `386` 产物即可。 |
| **`GOROOT` 版本错乱报错** | 全局 `GOROOT` 指向新版 Go 时直接调用 1.20 的 `go.exe` 会报 `compile version mismatch`。构建旧系统产物前临时设置 `$env:GOROOT`，编完立刻 `Remove-Item Env:\GOROOT`。 |
| **连接 `127.0.0.1` 出现 `proxy_redirect` 警告** | 本机透明代理接管了回环流量并转发到远端主机。看到警告后立即停止操作，改用真实网卡 IP 或排查代理规则。 |
| **`ps:` 复杂命令触发策略拦截** | 长命令行或含 `$_`、`try/catch`、多层管道易触发 EDR / SRP 规则。改用 `!run <脚本.ps1>` 落盘执行。 |
| **每条命令 `cd` / `set` 状态不保留** | 每条命令均为独立子进程。切换目录请使用 `!cd`，复杂多步状态逻辑请放入 `!run` 脚本。 |
| **命令输出只返回「已写入 ...axon-out-*.txt」** | 输出超过 `-max-output` 阈值已自动流式落盘。使用 `!grep` 在目标机过滤或 `!download` 取回，也可调大 `-max-output`。 |
| **macOS 提示“无法验证开发者”或拒绝运行** | 二进制经浏览器/隔空投送携带隔离属性，执行 `chmod +x ./axon && xattr -dr com.apple.quarantine ./axon`。 |
| **端口探测导致被控端记录一条“命令 0”空会话** | `Test-NetConnection` 等探活会建立完整 TCP 连接后立刻断开，属正常审计记录。 |
| **需要更高权限读取安全日志或改系统配置** | 会话继承目标机启动进程权限，无法在既有会话中原地提权；需以管理员身份重启目标机侧 `axon.exe`。 |
| **与旧版混用兼容性** | 控制端兼容 v0.1.x–v0.3.x 及历史 v1.0.x 明文 agent（自动降级解析旧 Hello 并跳过 `0x51` 身份帧）；启用 `-secret` 时需两端均为 `v0.4.0+`。 |

---

<div align="center">
  <strong>Axon</strong> · Lightweight Zero-Dependency Remote Operations & Diagnostics Toolkit
</div>
