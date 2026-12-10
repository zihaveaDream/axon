---
name: axon
description: 用 axon 单文件通道工具在授权主机上建立加密或兼容的命令执行与文件传输通道。覆盖模式选择、X25519+AES-256-GCM 传输加密、来源白名单、环境画像、脚本落盘执行、大输出溢写、三层误删防护、JSON 输出与审计日志。控制端支持 Windows / macOS / Linux，目标机仅 Windows。用于远程执行授权 Windows 命令、文件收发与只读取证采集；不用于漏洞利用或非 Windows 目标机。
---

# Axon 操作手册（v0.4.0）

单文件零依赖 Go 通道工具，单一可执行文件支持四种模式。核心能力：可选 X25519 + HMAC-SHA256 + AES-256-GCM 传输加密、来源 IP/CIDR 白名单、连接即环境画像、多会话并发、心跳与 `MsgBusy` 续期、进程树超时清理、脚本落盘执行（自动补 UTF-8 BOM）、大输出流式落盘、断点续传与流式 SHA-256、三层误删防护、双端 JSONL 审计日志。

仅用于已获明确授权的资产自查与安全验证。

---

## 1. 选择模式与安全参数

| 方向 | 目标机命令 | 控制端命令 | 适用场景 |
|---|---|---|---|
| **正向** | `-mode bind` | `-mode connect -server <目标IP>` | 控制端可达目标端口、目标允许入站 |
| **反向** | `-mode agent -server <控制端IP>` | `-mode listen` | 目标可出网、不想开目标入站端口 |

选型顺序：先验证单向可达性（如 `Test-NetConnection <目标IP> -Port 4444`），两边均可通时优先正向。

**安全建议（默认遵循）**：
- 优先通过环境变量 `AXON_SECRET` 传递共享密钥（启用双向认证与 AES-256-GCM 加密，且不暴露在命令行历史中）。
- 监听侧（`listen` / `bind`）尽量配合 `-allow <IP或CIDR>` 限制来源；只读巡检优先在目标机加 `-readonly`。

---

## 2. 编译与平台分工

| 角色 | Windows | macOS / Linux |
|---|---|---|
| 控制端（`listen` / `connect`） | 支持 | 支持 |
| 目标机（`agent` / `bind`） | 支持 | 不支持（启动即报错退出） |

按目标机系统版本选择 Go 工具链：
- **Win10 / Win11 / Server 2016+**：当前系统 Go 直接编译。
- **Win7 / Server 2008 R2 / 2012 R2**：**必须用 Go 1.20.x 编译（`amd64` 与 `386` 均需降级）**，否则 PE 子系统版本为 `10.0` 会被旧系统拒绝加载。

```powershell
$v = '0.4.0'
$d = (Get-Date -Format 'yyyyMMdd')

# Win10 / Win11 / Server 2016+
go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_windows_amd64.exe" ./cmd/axon

# Win7 / Server 2008 R2 / 2012 R2（替换 <GO120_ROOT> 为 Go 1.20 根目录）
$env:GOROOT = '<GO120_ROOT>'
$env:GOOS   = 'windows'
$go120 = Join-Path $env:GOROOT 'bin\go.exe'
$env:GOARCH = 'amd64'; & $go120 build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_windows_amd64_compat2012r2.exe" ./cmd/axon
$env:GOARCH = '386';   & $go120 build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_windows_386.exe" ./cmd/axon
Remove-Item Env:\GOARCH, Env:\GOOS, Env:\GOROOT

# macOS / Linux 控制端（务必确保上方 GOROOT 已清除）
$env:GOOS = 'darwin'
$env:GOARCH = 'arm64'; go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_macos_arm64" ./cmd/axon
$env:GOARCH = 'amd64'; go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_macos_amd64" ./cmd/axon
$env:GOOS = 'linux'
$env:GOARCH = 'amd64'; go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_linux_amd64" ./cmd/axon
Remove-Item Env:\GOOS, Env:\GOARCH
```

---

## 3. 标准操作流程

部署后可将版本化产物复制为短名 `axon.exe`（macOS / Linux 为 `axon`）便于调用。

**正向连接（带加密与白名单）：**

```powershell
# 目标机
$env:AXON_SECRET = '<共享密钥>'
.\axon.exe -mode bind -bind 0.0.0.0 -port 4444 -allow <控制端IP>/32 -checksum
```

```powershell
# 控制端（自动化 JSON + 审计日志）
$env:AXON_SECRET = '<共享密钥>'
.\axon.exe -mode connect -server <目标IP> -port 4444 -checksum -json -log .\audit.jsonl `
    -exec 'whoami' `
    -exec 'ps: Get-Date'
```

**连接后第一步**：核对环境画像（主机名、域/用户、`elevated` / `integrity`、系统版本、工作目录）。若出现 `proxy_redirect` 警告（连 `127.0.0.1` 却落到其他主机名），立刻断开并核查代理配置。

---

## 4. 参数速查

### 通用与安全
- `-mode`: `listen`（默认）/ `agent` / `bind` / `connect`
- `-port`: 端口（默认 `4444`）
- `-bind`: 监听地址（默认 `0.0.0.0`）
- `-server`: 对端地址（`agent` / `connect` 必填）
- `-secret`: 加密预共享密钥（留空自动读 `AXON_SECRET`；均空走明文兼容）
- `-allow`: 允许连入的 IP / CIDR，逗号分隔或重复传入（`listen` / `bind`）
- `-checksum`: 传输 SHA-256 校验（两端均开生效）

### 目标机（`agent` / `bind`）
- `-once` / `-retry`: 只连一次 / 重连间隔秒数（仅 `agent`，默认 `5`）
- `-cmd-timeout`: 单条命令超时秒数，超时终止整棵子进程树（默认 `0` 不限）
- `-no-scripts`: 禁用 `!run` 落盘脚本
- `-max-output`: 超限即时流式落盘阈值（默认 `4 MiB`，`0` 不限）
- `-trace`（默认开）/ `-trace-output`（默认 `10`）/ `-trace-log`（默认文件，`off` 关）
- `-guard`（默认开）/ `-protect <目录>`（可重复）/ `-readonly` / `-no-backup`

### 控制端（`listen` / `connect`）
- `-out-dir`: 下载保存目录（默认 `.`）
- `-heartbeat`（默认 `15`）/ `-hb-timeout`（默认 `5`）/ `-read-timeout`（默认 `300`，`MsgBusy` 自动续期）
- `-json` / `-log <文件>` / `-operator <标识>`
- `-exec <指令>`（可重复）/ `-exec-file <路径>`

---

## 5. 交互与自动化指令

| 指令 | 作用 |
|---|---|
| `<命令>` | `cmd.exe /C` 执行 |
| `ps: <命令>` | PowerShell 执行（复杂逻辑优先用 `!run`） |
| `!run <本地脚本>` | `.ps1` / `.cmd` / `.bat` 传至目标机临时落盘执行（`.ps1` 自动补 UTF-8 BOM） |
| `!grep <模式> <远端文件>` | 目标机 `findstr` 过滤（拒绝含 Shell 注入元字符的参数） |
| `!cd [目录]` | 切换或查询目标机工作目录 |
| `!upload <本地> [远端]` | 上传文件（别名 `!put`），支持续传与覆盖自动备份 |
| `!download <远端> [本地目录]` | 下载文件（别名 `!get`），支持续传与跨平台路径清洗 |
| `!sessions` / `!use <编号>` / `!all <命令>` | 会话列表 / 切换当前会话 / 全会话并发执行 |
| `!exit` / `!quit` / `!help` | 结束当前会话 / 优雅退出控制端 / 帮助 |

---

## 6. 误删防护与遇到拦截的处理

目标机默认开启三层防护，命中时返回退出码 `-2` 并写入 `ev=guard_block` 审计事件：
1. **命令/脚本预检（`-guard`）**：归一化路径（展开 `%VAR%` / `$env:VAR` / `~` / `$HOME`、剥离 `\\?\`、解析相对路径与盘根相对路径），拦截指向默认保护目录（`Desktop`/`Documents`/`Pictures`/`Downloads` + `C:\Windows` + `-protect`）或盘符根的删除/移动/截断/管道删除与 `-EncodedCommand`。
2. **上传覆盖备份**：覆盖前自动改名为 `<原名>.bak.<YYYYMMDDHHMMSS>`，备份失败直接拒收。
3. **只读硬模式（`-readonly`）**：仅白名单只读命令放行，禁止 `& && || | > >> < ; \` $()` 与换行，全局禁用 `!run` 与 `!upload`。

**遇到 `-2` 拦截时**：先核对是否手滑写错路径；确需变更时先 `!download` 备份，再由本机操作员手工处理，或调整 `-protect` 后重启目标机侧进程。

---

## 7. 高频排障速查

| 现象 | 原因与处理 |
|---|---|
| 握手报 `协议握手头无效` 或 `PSK 双向认证失败` | 两端 `-secret` / `AXON_SECRET` 不一致，或仅一端开启了加密。 |
| 连接立刻被拒且目标机提示未在白名单 | 来源 IP 未命中 `-allow` CIDR 规则。 |
| `2012 R2` 上报无法执行或双击无反应 | 产物由 Go 1.21+ 编译，换 Go 1.20.x 重编 `amd64`。 |
| `ps:` 报策略限制 `Access to %1 has been restricted` | 复杂命令行被 EDR/SRP 拦，改用 `!run <脚本.ps1>`。 |
| 输出返回 `已写入 ...axon-out-*.txt` | 超过 `-max-output` 已流式落盘，用 `!grep` 或 `!download` 获取。 |
| 报 `actively refused` 但刚启动目标进程 | 杀软首次扫描慢，启动后先轮询端口 `LISTENING` 再连。 |
| macOS 拒绝执行二进制 | 执行 `chmod +x ./axon && xattr -dr com.apple.quarantine ./axon`。 |
| 权限不足（`Medium Mandatory Level`） | 无法原地提权，需在管理员控制台重新启动目标机 `axon.exe`。 |
