<div align="center">

# Axon

**A Lightweight, Single-Binary, Zero-Dependency Cross-Platform Windows Operations & Diagnostics Channel**

English | [简体中文](README_zh.md)

[![Version](https://img.shields.io/badge/version-v0.4.0-0052a8?style=flat-square)](CHANGELOG.md)
[![Go](https://img.shields.io/badge/Go-1.20%2B%20Zero--Deps-00ADD8?style=flat-square&logo=go&logoColor=white)](go.mod)
[![Crypto](https://img.shields.io/badge/Transport-X25519%20%2B%20AES--256--GCM-1f2937?style=flat-square)](#security-and-safeguards)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-0078D6?style=flat-square)](#build-and-verification)

[Key Features](#key-features) · [Architecture & Protocol](#architecture-and-protocol) · [Quick Start](#quick-start) · [Flags & Commands](#flags-and-commands) · [Security & Safeguards](#security-and-safeguards) · [Build & Verification](#build-and-verification) · [Project Structure](#project-structure) · [Troubleshooting](#troubleshooting)

</div>

---

**Axon** is a single-binary remote operations and diagnostics channel built exclusively with the Go standard library. One executable supports all four operational modes (forward `bind` / `connect` and reverse `agent` / `listen`) for automated fleet inspection, authorized incident triage, and scripted workflows. The target agent supports **Windows 7 / Server 2008 R2 through Windows 11 / Server 2022+**, while the controller runs natively on **Windows, macOS, and Linux** with zero third-party libraries or external runtimes.

- Current Version: `v0.4.0` (see [CHANGELOG.md](CHANGELOG.md))
- AI Agent operational handbook: [SKILL.md](SKILL.md) · Engineering guidelines: [AGENTS.md](AGENTS.md)
- **Authorization Notice**: Use this tool strictly on assets where you have explicit authorization for diagnostics, operations, or security verification.

---

## Key Features

- **Single Binary, Four Modes, Zero Dependencies**: One executable covers both forward and reverse connectivity. Built strictly on Go 1.20+ standard library packages with no CGO or external dependencies, enabling one-command cross-compilation for Windows (`amd64` / `386`), macOS (`arm64` / `amd64`), and Linux controllers.
- **Optional Forward-Secret Encryption & IP Allowlist**: Enabling `-secret` (or the `AXON_SECRET` environment variable) activates **ephemeral X25519 key exchange + mutual HMAC-SHA256 authentication + AES-256-GCM record encryption** with monotonic sequence numbers. Pair with `-allow` for source IP/CIDR filtering; non-loopback listeners without `-secret` emit explicit security warnings while maintaining backward compatibility.
- **Instant Host Profiling & Multi-Session Concurrency**: Targets immediately report hostname, domain/user, elevation & integrity level, OS name/build, architecture, working directory, and boot time upon connecting. Controllers support multi-session management (`!sessions` / `!use`), parallel broadcast (`!all`), idle heartbeats, and execution-time `MsgBusy` keepalives.
- **Bounded-Memory Output Spilling & Process-Tree Cleanup**: Command outputs exceeding `-max-output` (default `4 MiB`) spill directly to a temporary file in O(1) memory instead of buffering huge logs in RAM. Timed-out or cancelled commands terminate the entire child process tree via a **Windows Job Object (`KILL_ON_JOB_CLOSE`)**, eliminating orphaned processes and hung pipes.
- **High-Throughput Resumable Transfers & Online SHA-256**: Coalesced buffered frame writes (`256 KiB` chunks + `256 KiB` disk buffering), `.part` resumable upload/download, cross-platform filename sanitization against path traversal, and **inline streaming SHA-256 verification** on fresh transfers (avoiding a redundant full-file disk read).
- **Script Staging & Encoding Auto-Repair**: `!run` transfers `.ps1` / `.cmd` scripts to a temporary file on the target and cleans up after execution, avoiding command-line length limits and EDR/SRP inline-command blocks. Valid UTF-8 `.ps1` scripts automatically receive a UTF-8 BOM so PowerShell 5.1 never truncates non-ASCII text; all command output passes through `DecodeToUTF8` (UTF-16 BOM / UTF-8 / OEM / ANSI).
- **Transparent Target-Side Tracing & 3-Layer Delete Guard**: Targets print live execution traces and write JSONL audit logs (including controller operator identity) by default, backed by three accident-prevention layers: normalized path/verb pre-checks (`-guard`), automatic timestamped backup before upload overwrite (rejecting the upload if backup fails), and strict `-readonly` mode.
- **Script & AI Automation Ready**: Built-in `-exec` / `-exec-file` batch execution, `-json` single-line JSONL event streaming, and `-log` independent audit logging for CI pipelines, scripts, and AI agents.

---

## Architecture and Protocol

### Layered Architecture

Dependencies flow strictly in one direction. Controller packages stay completely platform-agnostic, with Windows-only code isolated behind `*_windows.go` / `*_other.go` build tags:

```mermaid
flowchart LR
    CLI["cmd/axon<br/>Flags / Signals / Mode Dispatch"]
    CTL["internal/controller<br/>Session Scheduling / Dispatch / Heartbeat"]
    SESS["internal/session<br/>Per-Conn State / Resume / Busy Refresh"]
    AGENT["internal/agent (Windows)<br/>Exec / Spill / Job Cleanup / Transfers"]
    PROTO["internal/proto<br/>Buffered Framing / Payload Packing"]
    TRANS["internal/transport<br/>X25519+AES-256-GCM / AllowList"]
    GUARD["internal/guard<br/>Path Normalization / Guard / ReadOnly"]
    TRACE["internal/trace & emit<br/>Console Rendering / JSONL Audit"]
    BASE["internal/hello & winutil & progress<br/>Profiling / Decoding / Progress Bar"]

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

### Wire Protocol & Sequence

Transport runs over TCP (wrapped with the `AXN1` handshake + AES-256-GCM record layer when `-secret` is configured). Application frames use `1-byte type + 8-byte big-endian length + payload`, with an `8 MiB` maximum frame size:

| Type | Name | Direction | Payload |
|---|---|---|---|
| `0x01` | `CmdReq` | Controller → Agent | UTF-8 command line |
| `0x02` | `CmdResp` | Agent → Controller | `exit(int32)` + `out{u32,len}` + `err{u32,len}` |
| `0x10` | `PullReq` | Controller → Agent | UTF-8 remote file path |
| `0x11` | `FileStart` | Bidirectional | `name{u32,len}` + `size(u64)` + `hashFlag(u8)` + `[sha256 32B]` |
| `0x12` | `FileChunk` | Bidirectional | Raw file chunk bytes (default `256 KiB` / chunk) |
| `0x13` | `FileEnd` | Bidirectional | Empty |
| `0x14` | `ResumeAck` | Agent → Controller | `offset(u64)` |
| `0x15` | `ResumeReq` | Controller → Agent | `offset(u64)` |
| `0x30` | `Status` | Bidirectional | `ok(u8)` + `msg{u32,len}` |
| `0x40` | `SetCwd` | Controller → Agent | UTF-8 target directory (empty queries current cwd) |
| `0x50` | `Hello` | Agent → Controller | JSON (`HelloInfo` host profile) |
| `0x51` | `CtrlHello` | Controller → Agent | JSON (`CtrlInfo` operator identity, sent to `0.2.0+` agents) |
| `0x60` | `Ping` | Controller → Agent | Empty |
| `0x61` | `Pong` | Agent → Controller | Empty |
| `0x62` | `Busy` | Agent → Controller | Empty (sent every 5 s while a command is running) |
| `0x70` | `RunScript` | Controller → Agent | `interp(u8)` + script content |

```mermaid
sequenceDiagram
    participant C as Controller (listen / connect)
    participant A as Target (agent / bind)

    opt When -secret / AXON_SECRET is set
        C->>A: X25519 Hello + Nonce
        A->>C: X25519 Hello + Nonce
        C->>A: HMAC-SHA256 ClientAuth
        A->>C: HMAC-SHA256 ServerAuth
        Note over C,A: Derive directional AES-256-GCM keys & IVs
    end
    A->>C: 0x50 Hello (Host Profile JSON)
    C->>A: 0x51 CtrlHello (Operator Identity JSON, 0.2.0+)
    C->>A: 0x01 CmdReq / 0x70 RunScript
    loop Every 5s during long commands
        A-->>C: 0x62 Busy (refreshes controller read deadline)
    end
    A->>C: 0x02 CmdResp (exit + stdout + stderr)
```

- **Upload flow**: `FileStart` → `ResumeAck` → `FileChunk...` → `FileEnd` → `Status`
- **Download flow**: `PullReq` → `FileStart` → `ResumeReq` → `FileChunk...` → `FileEnd`

---

## Quick Start

### Modes & Platform Support

| Direction | Target Mode | Controller Mode | When to Use |
|---|---|---|---|
| **Forward** | `-mode bind` | `-mode connect -server <target-ip>` | Controller can reach target directly and inbound port is allowed |
| **Reverse** | `-mode agent -server <controller-ip>` | `-mode listen` | Target has outbound connectivity without opening an inbound port |

| Role | Windows | macOS / Linux |
|---|---|---|
| Controller (`listen` / `connect`) | Supported | Supported |
| Target (`agent` / `bind`) | Supported | Not supported (exits with error) |

### Recommended Setup: Encryption + Source Allowlist

Pass the pre-shared key via `AXON_SECRET` so it never appears in process command lines or shell history.

**Forward mode (target listens, controller connects):**

```powershell
# Target (Windows)
$env:AXON_SECRET = 'replace-with-strong-secret'
.\axon.exe -mode bind -bind 0.0.0.0 -port 4444 -allow 10.0.0.0/24 -checksum
```

```powershell
# Controller (Windows PowerShell)
$env:AXON_SECRET = 'replace-with-strong-secret'
.\axon.exe -mode connect -server <target-ip> -port 4444 -checksum -out-dir .\downloads
```

**Reverse mode (controller listens, target connects back):**

```bash
# Controller (macOS / Linux)
export AXON_SECRET='replace-with-strong-secret'
./axon -mode listen -port 4444 -allow 10.0.0.0/24 -out-dir ./downloads
```

```powershell
# Target (Windows)
$env:AXON_SECRET = 'replace-with-strong-secret'
.\axon.exe -mode agent -server <controller-ip> -port 4444
```

Upon connection, the controller immediately prints the target profile:

```text
[+] 会话 #1 上线：workstation-01（CORP\alice，管理员(已提权)）Windows 11/Server2022+ 10.0.22631 | amd64
    工作目录 C:\Users\alice\Desktop
    对端 10.0.0.15:52344 | 本地时间 2026-12-10 10:00:00 | 开机 2026-12-08 09:15:00
```

### Non-Interactive Batch & JSON Automation

```powershell
# Run inline commands with JSONL stdout and audit logging
.\axon.exe -mode connect -server <target-ip> -port 4444 -json -log .\audit.jsonl `
    -exec 'whoami' `
    -exec '!cd C:\Windows' `
    -exec 'ps: Get-Date'

# Run commands from a file (one per line, # comments, UTF-8 BOM tolerant)
.\axon.exe -mode connect -server <target-ip> -port 4444 -exec-file .\cmds.txt
```

On macOS / Linux, wrap `-exec` values in single quotes to prevent shell expansion of `$`, `!`, and backticks:

```bash
./axon -mode connect -server <target-ip> -port 4444 -json -log ./audit.jsonl \
    -exec 'whoami' -exec 'ps: Get-Date' -exec '!cd C:\Windows'
```

---

## Flags and Commands

### Common & Security Flags

| Flag | Default | Description |
|---|---|---|
| `-mode` | `listen` | Operational mode: `listen` / `agent` / `bind` / `connect` |
| `-port` | `4444` | TCP port shared across all four modes |
| `-bind` | `0.0.0.0` | Listen address (`listen` / `bind`) |
| `-server` | — | Peer IP or hostname (`agent` / `connect`) |
| `-secret` | empty | Pre-shared key for mutual auth & AES-256-GCM encryption; falls back to `AXON_SECRET`; plaintext compatibility mode when both are empty |
| `-allow` | unrestricted | Allowed source IP/CIDR list for `listen` / `bind` (comma-separated or repeatable) |
| `-checksum` | `false` | Verify file transfers with SHA-256 (must be enabled on both sides) |
| `-version` | `false` | Print version and exit |

### Target Flags (`agent` / `bind`)

| Flag | Default | Description |
|---|---|---|
| `-once` | `false` | `agent` only: connect once and exit on disconnect |
| `-retry` | `5` | `agent` only: reconnect interval in seconds |
| `-cmd-timeout` | `0` | Per-command timeout in seconds (`0` = unlimited); kills full process tree on timeout |
| `-no-scripts` | `false` | Disable `!run` staged script execution |
| `-max-output` | `4 MiB` | Spill output to temp file when exceeded (`0` = unlimited) |
| `-trace` | `true` | Print live execution trace on the target console |
| `-trace-output` | `10` | Max preview lines printed per command/script (`0` = byte count only) |
| `-trace-log` | auto filename | Target-side JSONL trace log path (`off` disables file logging) |
| `-guard` | `true` | Enable destructive command/path pre-check (returns exit code `-2` when blocked) |
| `-protect` | built-in set | Additional protected directory prefix (repeatable) |
| `-readonly` | `false` | Hard read-only mode: allowlist read-only commands only; blocks scripts and uploads |
| `-no-backup` | `false` | Disable automatic `.bak.<timestamp>` backup before upload overwrite |

### Controller Flags (`listen` / `connect`)

| Flag | Default | Description |
|---|---|---|
| `-out-dir` | `.` | Default local download directory for `!download` |
| `-heartbeat` | `15` | Idle session ping interval in seconds (`0` disables) |
| `-hb-timeout` | `5` | Heartbeat response timeout in seconds |
| `-read-timeout` | `300` | Read deadline in seconds (automatically refreshed by `MsgBusy`) |
| `-json` | `false` | Emit single-line JSONL events to stdout |
| `-log` | empty | Append JSONL audit events to file (works even when `-json` is off) |
| `-operator` | `user@host` | Operator label sent to target for trace display (audit only, not auth) |
| `-exec` | — | Non-interactive command to run (repeatable) |
| `-exec-file` | — | Load batch commands from file (appended after `-exec`) |

### Interactive Commands

| Command | Description |
|---|---|
| `<command>` | Execute via `cmd.exe /C` |
| `ps: <command>` | Execute via `powershell.exe -NoProfile -NonInteractive -Command` |
| `!run <local-script>` | Stage `.ps1` / `.cmd` / `.bat` to target temp dir, execute, and remove |
| `!grep <pattern> <remote-file>` | Filter remote file via `findstr` (with shell-injection validation) |
| `!cd [dir]` | Change or query target working directory |
| `!upload <local> [remote]` | Upload file (alias `!put`) with `.part` resume and overwrite backup |
| `!download <remote> [local-dir]` | Download file (alias `!get`) with `.part` resume and path sanitization |
| `!sessions` | List active sessions with elevation, cwd, and last activity (alias `!ls`) |
| `!use <id>` | Switch active session (alias `!s <id>`) |
| `!all <command>` | Run command concurrently across all live sessions |
| `!exit` | Close active session and instruct target agent to exit |
| `!quit` | Gracefully close controller and all sessions |
| `!help` | Show built-in command reference |

### Controller JSONL Events

Both `-json` and `-log` emit one JSON object per line with `ev` and `ts`:

```json
{"ev":"session_up","id":1,"host":"workstation-01","user":"CORP\\alice","elevated":true,"integrity":"High","os":"Windows 11/Server2022+","arch":"amd64","cwd":"C:\\Users\\alice","ts":"2026-12-10T10:00:00+08:00"}
{"ev":"cmd_result","ok":true,"line":"whoami","exit":0,"stdout":"corp\\alice\r\n","stderr":"","id":1,"ts":"2026-12-10T10:00:01+08:00"}
```

Event kinds: `listen`, `session_up`, `ctrl_identity`, `ctrl_identity_skipped`, `session_down`, `cmd_result`, `cwd`, `upload`, `download`, `sessions`, `warning`, `error`, `shutdown`.

---

## Security and Safeguards

### 1. Transport Encryption & Access Control

- **Authenticated Handshake**: When `-secret` or `AXON_SECRET` is set, every TCP connection generates fresh ephemeral X25519 keys and 16-byte random nonces, performs mutual HMAC-SHA256 verification bound to the handshake transcript, and derives directional AES-256-GCM keys and IVs with monotonic 64-bit sequence AAD for forward secrecy and replay protection.
- **IP/CIDR Allowlist**: `-allow 10.0.0.0/24` or `-allow 127.0.0.1,10.1.2.3` rejects unauthorized peers before handshake processing.
- **Compatibility**: Omitting `-secret` on both sides keeps legacy plaintext wire compatibility; binding a non-loopback address without `-secret` emits a visible warning.

### 2. Target-Side Execution Trace (Enabled by Default)

Targets render a real-time tree to stderr and append structured JSONL events to `axon-agent-trace-<hostname>-<YYYYMMDD>.jsonl` (falling back to `%TEMP%` if the working directory is not writable):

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

- Heartbeats are counted without console spam; ANSI colors activate only on real terminals.
- JSONL events: `session_open`, `ctrl_identity`, `cmd`, `script`, `cwd`, `upload`, `download`, `guard_block`, `error`, `session_close`.

### 3. Three-Layer Delete Guard (Enabled by Default)

| Layer | Toggle | Behavior |
|---|---|---|
| **Layer 1: Command & Script Pre-Check** | `-guard` (default on) | Inspects destructive verbs (`del`, `rd`, `rm`, `move`, `ren`, `format`, `cipher /w`, `robocopy /mir\|/purge`, PowerShell `Remove-Item`/`ri`/`Clear-Content`/`clc`/`Set-Content`/`sc`/`Out-File`/`Move-Item`/`mi`), single-`>` truncation, piped deletions, and decoded `-EncodedCommand` payloads against normalized paths (expanding `%VAR%`/`$env:VAR`/`~`/`$HOME`, stripping `\\?\`, resolving relative & drive-root paths). Blocks matches against protected directories, drive roots, or `cd`+delete mixes with exit code `-2`. |
| **Layer 2: Upload Overwrite Backup** | Default on (`-no-backup` disables) | Renames existing destination files to `<name>.bak.<YYYYMMDDHHMMSS>` (auto-incrementing `-1`…`-9` on same-second collisions); rejects the upload if backup fails. |
| **Layer 3: Hard Read-Only Mode** | `-readonly` (default off) | Allows only allowlisted read-only commands, blocks shell metacharacters (`& && \|\| \| > >> < ; \` $()` and newlines), and disables `!run` and `!upload`. |

Built-in protected directories: `%USERPROFILE%\Desktop`, `Documents`, `Pictures`, `Downloads`, and `C:\Windows` (extendable via repeatable `-protect`).

> **Security Boundary**: Command pre-checking is a heuristic anti-mistake safeguard, not an adversarial sandbox. For strict enforcement, run the agent under a least-privilege account with read-only NTFS ACLs and Volume Shadow Copy (VSS).

---

## Build and Verification

### Requirements

- **Go Toolchain**: `Go 1.20+` (zero external dependencies, supports fully offline builds)
- **Windows 10 / 11 / Server 2016+ Targets**: Build with any recent Go release (e.g., Go 1.27+)
- **Windows 7 / 8 / Server 2008 R2 / 2012 R2 Targets**: **Must be built with Go 1.20.x (both `amd64` and `386`)**. Binaries built with Go 1.21+ set PE `MajorSubsystemVersion = 10.0` (and Go 1.24+ imports `bcryptprimitives.dll!ProcessPrng`), which Windows Server 2012 R2 (NT 6.3) rejects at load time.

### Build Commands

Artifacts are written to `target/` using `axon_v<version>_<YYYYMMDD>_<os>_<arch>[.exe]`:

```powershell
$v = '0.4.0'
$d = (Get-Date -Format 'yyyyMMdd')

# 1. Windows 10 / 11 / Server 2016+ (system Go)
go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_windows_amd64.exe" ./cmd/axon

# 2. Windows 7 / Server 2008 R2 / 2012 R2 compatible builds (replace <GO120_ROOT>)
$env:GOROOT = '<GO120_ROOT>'
$env:GOOS   = 'windows'
$go120 = Join-Path $env:GOROOT 'bin\go.exe'
$env:GOARCH = 'amd64'; & $go120 build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_windows_amd64_compat2012r2.exe" ./cmd/axon
$env:GOARCH = '386';   & $go120 build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_windows_386.exe" ./cmd/axon
Remove-Item Env:\GOARCH, Env:\GOOS, Env:\GOROOT

# 3. macOS / Linux controllers (ensure GOROOT is cleared first)
$env:GOOS = 'darwin'
$env:GOARCH = 'arm64'; go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_macos_arm64" ./cmd/axon
$env:GOARCH = 'amd64'; go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_macos_amd64" ./cmd/axon
$env:GOOS = 'linux'
$env:GOARCH = 'amd64'; go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_linux_amd64" ./cmd/axon
Remove-Item Env:\GOOS, Env:\GOARCH
```

### Unit Tests & Cross-Platform Checks

```powershell
# Run all 10 test packages (in-memory net.Pipe + t.TempDir, no real listening ports)
go test -count=1 ./...

# Cross-platform vet and build verification
go vet ./...
$env:GOOS = 'darwin'; $env:GOARCH = 'arm64'; go vet ./...; go build ./...
$env:GOOS = 'linux';  $env:GOARCH = 'amd64'; go vet ./...; go build ./...
Remove-Item Env:\GOOS, Env:\GOARCH
```

### Local End-to-End Verification

```powershell
# Terminal 1: Target
$env:AXON_SECRET = 'dev-test-key'
.\target\axon.exe -mode bind -bind 127.0.0.1 -port 4599 -allow 127.0.0.1 -checksum -max-output 1000

# Terminal 2: Controller
$env:AXON_SECRET = 'dev-test-key'
.\target\axon.exe -mode connect -server 127.0.0.1 -port 4599 -checksum `
    -exec 'whoami' `
    -exec '!cd C:\Windows' `
    -exec 'dir' `
    -exec '!grep localhost C:\Windows\System32\drivers\etc\hosts'
```

---

## Project Structure

```text
axon/
├── cmd/axon/
│   ├── main.go                 Entry point: flags, env secret fallback, signal shutdown, mode dispatch
│   ├── agent_flags.go          Platform-neutral agent/bind flag struct
│   ├── agent_mode_windows.go   Windows target mode dispatcher
│   └── agent_mode_other.go     Non-Windows target mode guard error
├── internal/
│   ├── transport/              X25519 + HMAC-SHA256 + AES-256-GCM encryption & IP/CIDR allowlist
│   ├── proto/                  Buffered framing, payload codecs, max-frame cap, streaming SHA-256
│   ├── hello/                  Host profile & controller identity codecs (collect_windows.go Windows-only)
│   ├── winutil/                Win32 decoding, arg escaping, Job Object tree cleanup, TTY detection
│   ├── guard/                  Delete guard: policy (guard.go), lexer (parse.go), path normalizer (path.go)
│   ├── agent/                  Windows target: session loop (agent.go), exec/spill (exec.go), transfers (transfer.go)
│   ├── session/                Controller session state, resume, online SHA-256, busy refresh
│   ├── controller/             Event loop & heartbeats (controller.go), command dispatch (commands.go)
│   ├── emit/                   Unified controller output (human / JSONL / audit log)
│   ├── trace/                  Target execution trace console renderer & JSONL logger
│   └── progress/               Terminal transfer progress bar & byte formatter
├── docs/                       Historical design plans and investigation notes
├── target/                     Build artifacts (gitignored) & local artifacts/
├── go.mod                      Go module definition (go 1.20, zero external dependencies)
├── README.md                   English README (default)
├── README_zh.md                Simplified Chinese README
├── CHANGELOG.md                Release changelog
├── SKILL.md                    AI Agent operational handbook
└── AGENTS.md                   Development, build, and artifact conventions
```

---

## Troubleshooting

| Symptom / Issue | Cause & Resolution |
|---|---|
| **Binary fails to launch on Windows Server 2012 R2** | Built with Go 1.21+ (`PE Subsystem 10.0`). Rebuild `amd64` or `386` using Go 1.20.x. |
| **`compile: version does not match go tool version`** | Global `GOROOT` points to a newer Go while invoking Go 1.20. Set `$env:GOROOT` temporarily during 1.20 builds and clear it afterward. |
| **`proxy_redirect` warning when connecting to `127.0.0.1`** | A local transparent proxy hijacked loopback traffic to another host. Stop immediately and verify network/proxy rules. |
| **`ps:` command blocked by policy rule** | Complex inline PowerShell (`$_`, `try/catch`, deep pipelines) triggered EDR/SRP. Use `!run <script.ps1>` instead. |
| **`cd` or `set` does not persist across commands** | Every command runs in a fresh child process. Use `!cd` for directory changes or `!run` for multi-step scripts. |
| **Output returns a temp file path (`axon-out-*.txt`)** | Output exceeded `-max-output` and spilled to disk. Filter remotely with `!grep` or fetch with `!download`. |
| **macOS blocks binary execution** | Quarantine attribute set by browser/AirDrop. Run `chmod +x ./axon && xattr -dr com.apple.quarantine ./axon`. |
| **Empty session with `0 commands` in target trace** | Port probes (e.g., `Test-NetConnection`) complete a TCP handshake and disconnect immediately; expected behavior. |
| **Access denied on security logs or system settings** | Sessions inherit the launching process token and cannot elevate in place. Restart target `axon.exe` from an Administrator console. |
| **Mixed-version compatibility** | Controllers support legacy `v0.1.x`–`v0.3.x` and `v1.0.x` plaintext agents automatically; `-secret` encrypted transport requires `v0.4.0+` on both ends. |

---

<div align="center">
  <strong>Axon</strong> · Lightweight Zero-Dependency Remote Operations & Diagnostics Toolkit
</div>
