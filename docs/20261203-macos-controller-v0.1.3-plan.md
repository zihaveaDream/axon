# macOS 控制端改造方案（1.2.0 → 0.1.3）

- 日期：2026-12-03
- 目标版本：v0.1.3（`cmd/axon/main.go` 的 `version` 常量）
- 版本线：包化重构后新开 0.1.x，取代旧扁平目录的 1.2.0 版本线
- 状态：已实现（2026-12-03），macOS 运行时未实测
- 基线：包化布局（`cmd/axon` + `internal/*`），2026-12-03 本机实测 `go build ./...` 通过

## 0. 基线与证据

工作区在 2026-12-03 已完成从扁平目录到包化布局的迁移，产物目录改为 `target/`。本方案按包化布局编写。

darwin 交叉编译目前一个包都匹配不到——全部 10 个 `.go` 文件都带 `//go:build windows`：

```
$env:GOOS='darwin'; $env:GOARCH='arm64'; go build ./...
go: warning: "./..." matched no packages
```

逐包的真实平台依赖（已按包化后的导出符号核对）：

| 包 | 平台依赖 | macOS 控制端是否需要 |
|---|---|---|
| `internal/proto` | 无（`FileSHA256` 已用 `os.Open`） | 需要，可移植 |
| `internal/session` | 无 | 需要，可移植 |
| `internal/controller` | 仅 `winutil.IsTerminal` | 需要，可移植 |
| `internal/emit` | 无 | 需要，可移植 |
| `internal/progress` | 无（`fmt`/`io`/`strings`/`time`） | 需要，可移植 |
| `internal/hello` | `Collect` 走 Win32；`HelloInfo` 与编解码可移植 | 拆分 |
| `internal/winutil` | kernel32 / advapi32 / ntdll / `syscall` | 拆两文件，只留 3 个函数可移植 |
| `internal/agent` | `syscall.SysProcAttr{CmdLine,HideWindow}`、`cmd.exe`、`powershell.exe` | 保留 Windows |
| `cmd/axon` | `winutil.EnableUTF8Console`/`RestoreConsoleCP`；`agent.RunReverse`/`RunBind` | 拆分 |

结论：控制端那一半（`controller` + `session` + `proto` + `emit` + `progress`）本来就与平台无关，只是被 build tag 一起锁在 Windows 上；真正搬不走的是 `internal/agent` 和 `internal/winutil` 的 Win32 部分。协议零改动——命令输出已在 agent 侧经 `winutil.DecodeToUTF8` 转成 UTF-8 后传输。

## 1. 目标

让 macOS（Apple Silicon / Intel）能编译并运行**控制端**（`-mode listen` / `-mode connect`），由 macOS 上的 AI 通过 `-exec` / `-exec-file` / `-json` 操作 Windows 目标机上的 `axon.exe`（`-mode agent` / `-mode bind`）。

不做的事：

- 不改协议（帧格式、`proto` 消息类型常量、载荷结构一律不动）。
- 不改 `internal/agent` 的执行逻辑（Windows 目标机侧本来就是 Windows 专用）。
- 不支持 macOS / Linux 作目标机（没有 `cmd.exe` / PowerShell；镜像一套 sh 执行不在本次范围）。
- 不新增第三方依赖（不引入 `golang.org/x/term`）。

## 2. 改动清单

| 路径 | 动作 | 理由 |
|---|---|---|
| `internal/proto/proto.go` | 去掉 build tag | 无平台依赖 |
| `internal/session/session.go` | 去掉 build tag | 纯网络/文件逻辑 |
| `internal/controller/controller.go` | 去掉 build tag | 只用 `winutil.IsTerminal`，由平台实现层提供 |
| `internal/emit/emit.go` | 去掉 build tag | 纯输出 |
| `internal/progress/progress.go`、`progress_test.go` | 去掉 build tag | 纯字符串渲染 + 单测 |
| `internal/hello/hello.go` | 去掉 tag，只留 `HelloInfo`、`Marshal`、`Unmarshal`、`Summary`、`NeedsElevation` | 控制端只消费结构体 |
| `internal/hello/collect_windows.go` | **新增**（`//go:build windows`）：`Collect` | 采集依赖 Win32 |
| `internal/winutil/winutil.go` | **改名为 `winutil_windows.go`**，内容不变（tag 保留） | 与下面的非 Windows 文件成对 |
| `internal/winutil/winutil_other.go` | **新增**（`//go:build !windows`）：`EnableUTF8Console`、`RestoreConsoleCP`、`IsTerminal` | 控制端入口与终端判定 |
| `internal/agent/agent.go` | 不动 | 目标机侧，Windows 专用 |
| `cmd/axon/main.go` | 去掉 tag；`agent`/`bind` 分支改为调 `runAgentMode`；`version` 改为 `0.1.3` | 让 `-mode` 分发跨平台 |
| `cmd/axon/agent_flags.go` | **新增**（无 tag）：`agentFlags` 结构体 | 让非 Windows 平台也能解析参数而不引用 `agent.Options` |
| `cmd/axon/agent_mode_windows.go` | **新增**（`//go:build windows`）：`runAgentMode` → `agent.RunReverse` / `agent.RunBind` | 保持 Windows 行为不变 |
| `cmd/axon/agent_mode_other.go` | **新增**（`//go:build !windows`）：`runAgentMode` 返回「仅 Windows 可用」 | 明确报错，不静默失败 |
| `README.md` / `SKILL.md` / `AGENTS.md` / `.gitignore` | 同步，见第 5 节 | 文档与仓库卫生 |

关键点：`agent.Options` 定义在 Windows 专用包里，非 Windows 平台引用不到，所以入口层的参数必须用平台无关的 `agentFlags` 承接，由 `runAgentMode` 各平台各自转换。

## 3. 详细改造

### 3.1 去掉 build tag

删除下列文件**第一行**的 `//go:build windows` 及其后空行：

```
internal/proto/proto.go
internal/session/session.go
internal/controller/controller.go
internal/emit/emit.go
internal/progress/progress.go
internal/progress/progress_test.go
internal/hello/hello.go      # 拆分后，见 3.2
cmd/axon/main.go
```

### 3.2 `internal/hello` 拆分

`hello.go`（去 tag）只保留类型与编解码：

```go
package hello

import (
	"encoding/json"
	"fmt"
)

type HelloInfo struct { /* 字段原样 */ }

func (h *HelloInfo) Marshal() ([]byte, error)        { return json.Marshal(h) }
func (h *HelloInfo) Summary() string                 { /* 原样 */ }
func (h *HelloInfo) NeedsElevation() bool            { return !h.Elevated }

func Unmarshal(b []byte) (*HelloInfo, error) { /* 原样 */ }
```

`collect_windows.go`（新增）承接 `Collect`，import `os` / `runtime` / `time` / `axon/internal/winutil`，代码逐字迁移。

### 3.3 `internal/winutil` 拆两文件

现有 `winutil.go` 原样重命名为 `winutil_windows.go`（`//go:build windows` 保留），一行不改。

新增 `winutil_other.go`：

```go
//go:build !windows

package winutil

import "os"

// EnableUTF8Console 非 Windows 平台没有输出代码页概念，返回 0 表示无需恢复。
func EnableUTF8Console() uint32 { return 0 }

// RestoreConsoleCP 对应空实现。
func RestoreConsoleCP(uint32) {}

// IsTerminal 用字符设备标志判断。macOS / Linux 的 tty 与 pty 都是 ModeCharDevice，
// 管道与重定向文件不是，所以进度条在 -json 或重定向到文件时不刷屏。
func IsTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
```

只需要这三个函数：`winutil` 在可移植路径上仅被 `cmd/axon`（`EnableUTF8Console`、`RestoreConsoleCP`）和 `internal/controller`（`IsTerminal`）引用；`DecodeToUTF8`、`ResolvePath`、`InitialCwd`、`Comspec`、`OSName`、`OSBuild`、`IsElevated`、`BootTime` 只在 `internal/agent` 与 `hello.Collect` 里用，两者都留在 Windows 侧，无需非 Windows 实现。

### 3.4 `cmd/axon/agent_flags.go`（新增，无 tag）

```go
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
	Version    string
}
```

### 3.5 `cmd/axon/agent_mode_windows.go` / `agent_mode_other.go`

```go
//go:build windows

package main

import (
	"fmt"

	"axon/internal/agent"
)

// runAgentMode 分发目标机侧两种模式；仅 Windows 有实现。
func runAgentMode(f agentFlags) error {
	opts := agent.Options{
		CmdTimeout: f.CmdTimeout,
		NoScripts:  f.NoScripts,
		MaxOutput:  f.MaxOutput,
		Checksum:   f.Checksum,
		Version:    f.Version,
	}
	if f.Mode == "agent" {
		if f.Server == "" {
			return fmt.Errorf("agent 模式必须指定 -server")
		}
		agent.RunReverse(f.Server, f.Port, f.Once, f.Retry, opts)
		return nil
	}
	return agent.RunBind(f.Bind, f.Port, opts)
}
```

```go
//go:build !windows

package main

import "fmt"

// runAgentMode 非 Windows 平台没有 cmd.exe / PowerShell，目标机侧两种模式不适用。
func runAgentMode(f agentFlags) error {
	return fmt.Errorf("-mode %s 仅 Windows 可用；当前平台只能作控制端（-mode listen / -mode connect）", f.Mode)
}
```

### 3.6 `cmd/axon/main.go`

两个 case 合并，其余分支不变：

```go
	case "agent", "bind":
		if err := runAgentMode(agentFlags{
			Mode:       *mode,
			Bind:       *bind,
			Server:     *server,
			Port:       *port,
			Once:       *once,
			Retry:      *retry,
			CmdTimeout: *cmdTimeout,
			MaxOutput:  *maxOutput,
			NoScripts:  *noScripts,
			Checksum:   *checksum,
			Version:    version,
		}); err != nil {
			fatal(err)
		}
```

同时把 `const version = "1.2.0"` 改为 `"0.1.3"`。

注意版本线是**下跳**：旧扁平目录的产物报 `1.2.0`，包化重构后的新仓从 `0.1.x` 起算，所以 `agent_version` 字段会从 `1.2.0` 变成 `0.1.3`。新旧混用排查时不能按「数字大的是新版」判断，要用「是不是 `0.1.x` 这条线」区分；README「已知坑」里的新旧兼容条目建议改成按版本线描述，而不是按大小比较。

## 4. 构建与验证

### 4.1 构建

```powershell
cd <仓库根目录>

# 产物名带版本与日期：axon_v<版本>_<YYYYMMDD>_<平台>_<架构>
$v = '0.1.3'; $d = '20261203'

# Windows 产物（行为不变，回归用）
go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_windows_amd64.exe" .\cmd\axon
go test ./...

# macOS 交叉编译：两个架构各一份
$env:GOOS='darwin'
$env:GOARCH='arm64'; go vet ./...; go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_macos_arm64" .\cmd\axon
$env:GOARCH='amd64'; go vet ./...; go build -trimpath -ldflags "-s -w" -o "target/axon_v${v}_${d}_macos_amd64" .\cmd\axon
Remove-Item Env:\GOOS,Env:\GOARCH
```

Win7/8/2012 的 386 产物仍按 `AGENTS.md` 用 Go 1.20.14 单独出（改 GOROOT 那套流程不变）。

协议与版本兼容边界不变：新版控制端连 v1.0.x 旧 agent 的降级解析、旧控制端连新 agent 的 `FileStart` 错位问题（见 README 已知坑），macOS 控制端受同样约束，排查前先比两端 `-version`。

### 4.2 本机可验证项

| 检查 | 判据 |
|---|---|
| darwin/arm64 + amd64 编译 | 不再出现 `matched no packages`，生成两个 Mach-O 产物 |
| darwin `go vet ./...` | 无输出，证明 `!windows` 分支类型检查通过、无 Windows 符号泄漏 |
| Windows 编译与单测 | `go build ./...` 退出码 0；`go test ./...` 全绿（进度条、字节格式化） |
| Windows 端到端回归 | 双终端 `-mode bind` + `-mode connect -exec 'whoami' -exec '!cd C:\Windows' -exec 'dir'`，画像、命令、目录切换正常 |

### 4.3 未实测项（需额外环境）

本机没有 macOS 真机，也没有 WSL / Docker，`!windows` 的**运行时**路径只能在 Linux 主机补测。方式（需批准远端上传，产物落 `/tmp/.tmp/axon_verify/`）：

```bash
# 交叉编译 linux/amd64 产物上传后，在一台已授权 Linux 主机上
./axon_v0.1.3_20261203_linux_amd64 -mode connect -server <Windows-IP> -port 4444 -json -exec 'whoami'
```

要覆盖：`IsTerminal` 在管道下返回 false（进度条静默）、`-mode listen` 接受 Windows agent 反向连入、`!upload` / `!download` 续传、`-json` 事件流。

macOS 真机另需确认：Gatekeeper 隔离属性（`xattr -dr com.apple.quarantine ./axon`）、首次 `-mode listen` 的入站防火墙弹窗、交互模式（无 readline，方向键无历史）。

## 5. 文档同步

| 文件 | 改动 |
|---|---|
| `README.md` | 「编译」加 darwin 交叉编译段与产物表（`axon_v0.1.3_20261203_macos_arm64` / `_macos_amd64`）；「已知坑」追加：mac 版无 `agent`/`bind`、交互模式无行编辑、隔离属性、入站防火墙弹窗；「目录说明」按 `cmd/axon` + `internal/*` + `target/` 重写 |
| `SKILL.md` | 新增「macOS / Linux 控制端」小节，用 bash 示例：`./axon -mode listen -port 4444 -out-dir ./downloads`、`-exec 'ps: Get-Date'` 用单引号、`./axon -mode connect ... -json`；标明非 Windows 平台上 `agent`/`bind` 直接报错 |
| `AGENTS.md` | 「目录结构」按包化布局重写（`cmd/axon`、`internal/{agent,controller,emit,hello,progress,proto,session,winutil}`、`target/`），补 5 个新增文件；构建命令改用 `.\cmd\axon` 与 `target\` 输出；「测试」段补 `GOOS=darwin go vet ./...` |
| `.gitignore` | **已完成**：`/target/axon*` 忽略全部带日期版本的产物、不误伤 `target/go-rs.exe`；另含 `/target/artifacts/`、`/.tmp/`、`*.test`、`coverage.out`、`*.part` |

## 6. 风险与回滚

| 风险 | 影响 | 处置 |
|---|---|---|
| 误把 Windows 专用符号留在无 tag 文件 | darwin 编译/vet 失败 | 编译即暴露；两个平台都跑 `go vet ./...` |
| `agent.Options` 被入口层直接引用 | darwin 编译失败 | 入口层统一用 `agentFlags`，见 3.4 |
| `IsTerminal` 判定与 macOS 实际不符 | 进度条在 tty 下不显示（不影响命令） | 用 `ModeCharDevice` 判定；真机未实测，见 4.3 |
| 交互模式无行编辑/历史 | AI 走 `-exec` 无影响，人工操作体验差 | 本次不做；后续可加 `golang.org/x/term` |
| 平台函数双实现签名漂移 | 链接期缺符号 | 三函数集中在 3.3 节，双平台 `go build` 校验 |

回滚：纯文件级改动。恢复方式为把 `//go:build windows` 加回 7 个文件首行、`winutil_other.go` 与 `agent_mode_other.go` 删除、`winutil_windows.go` 改回 `winutil.go`、`cmd/axon` 恢复原 `switch`，然后重出 Windows 产物。

工作量：8 个文件改 + 5 个文件新增，约 160 行；不改协议、不改 `internal/agent` 业务逻辑。

## 7. 执行顺序

1. 新增 `internal/winutil/winutil_other.go`、`internal/hello/collect_windows.go`、`cmd/axon/agent_flags.go`、`cmd/axon/agent_mode_windows.go`、`cmd/axon/agent_mode_other.go`（此步后仍只有 Windows 能编过）。
2. 拆 `internal/hello/hello.go`；改 `cmd/axon/main.go` 的 `switch`；`winutil.go` 改名为 `winutil_windows.go`。
3. 逐个去掉 8 个文件的 build tag，每去一个跑一次 Windows `go build ./...`。
4. `go test ./...` + `GOOS=darwin` 双架构 `go vet`/`go build`。
5. 把 `version` 改为 `0.1.3`，重出 Windows 与 mac 产物到 `target/`。
6. 同步三份文档（`.gitignore` 已于 2026-12-03 改好，无需重复操作），最后 `git status --short` 确认没有临时产物散落在 `.tmp/` 之外。

## 8. 执行结果（2026-12-03 完成）

执行中修正了方案本身的一处遗漏：`internal/controller/controller.go` 原来只写在基线表里，改动清单和去 tag 列表都漏了它，导致首次 `GOOS=darwin go vet` 报 `build constraints exclude all Go files in internal\controller`，已补入。

### 改动

- 去掉 build tag：`internal/proto`、`internal/session`、`internal/controller`、`internal/emit`、`internal/progress`（含测试）、`internal/hello/hello.go`、`cmd/axon/main.go`
- 新增：`internal/winutil/winutil_other.go`、`internal/hello/collect_windows.go`、`cmd/axon/agent_flags.go`、`cmd/axon/agent_mode_windows.go`、`cmd/axon/agent_mode_other.go`
- 改名：`internal/winutil/winutil.go` → `winutil_windows.go`
- 拆分：`hello.Collect` 从 `hello.go` 移到 `collect_windows.go`
- 版本：`cmd/axon/main.go` 的 `version` 改为 `0.1.3`
- 产物命名：`target/axon_v<X.Y.Z>_<YYYYMMDD>_<平台>_<架构>`，例 `axon_v0.1.3_20261203_windows_amd64.exe`、`axon_v0.1.3_20261203_macos_arm64`（版本与日期都进文件名，与 AGENTS.md「产物约定」一致）
- 未动：`internal/agent/agent.go`、协议常量、载荷结构

### 验证结果

| 检查 | 命令 | 结果 |
|---|---|---|
| Windows 编译 | `go build ./...` | exit=0 |
| Windows 静态检查 | `go vet ./...` | exit=0 |
| darwin 静态检查 | `GOOS=darwin GOARCH=arm64 go vet ./...` | exit=0 |
| darwin 编译 | `GOOS=darwin` arm64 / amd64 `go build -o target/axon_v0.1.3_20261203_macos_*` | 两份 Mach-O 64（magic `cf fa ed fe`），3,431,426 / 3,638,192 字节 |
| 单元测试 | `go test ./...` | `ok axon/internal/progress`，其余 no test files |
| darwin 依赖集合 | `GOOS=darwin go list -deps ./cmd/axon` | 含 `emit`/`proto`/`hello`/`progress`/`session`/`winutil`/`controller`，**不含 `agent`** |
| 产物版本 | `target/axon_v0.1.3_20261203_windows_amd64.exe -version`、`_windows_386.exe -version` | 均输出 `axon 0.1.3` |
| 端到端回归 | 本机 `-mode bind` + `-mode connect` | 环境画像、`whoami`、`!cd`、`dir`、`-json` 事件流、`-log` 审计日志均正常 |
| 文件传输 | `-checksum` 下 `!upload` + `!download` 回环 | 上传 22 字节、下载 22 B，两端 SHA-256 一致 |
| 大输出落盘 | bind 侧 `-max-output 200` 执行 `dir C:\Windows\System32` | 仅回 `[输出 268866 字节超过上限 200，已写入 ...gvout-...txt]` |
| 产物清单 | `target/` | `axon_v0.1.3_20261203_windows_amd64.exe` 3,893,248（PE）、`_windows_386.exe` 2,615,808（PE，Go 1.20.14）、`_macos_arm64` 3,431,426、`_macos_amd64` 3,638,192（均 Mach-O 64） |

### 仍未实测

- macOS 真机运行：无 mac 机器，`winutil_other.go` 的 `IsTerminal` 在 macOS tty/pty 下的实际判定、进度条行为未跑。
- `agent_mode_other.go` 的报错路径未真跑（本机是 Windows），仅做了编译与 `go vet` 层验证。
- Gatekeeper 隔离属性、首次 `-mode listen` 的入站防火墙弹窗、交互模式无行编辑，均未实测。

### 观察到但未处理

控制端 `-exec` 跑完即关闭时，bind 侧日志会出现 `wsasend: An established connection was aborted by the software in your host machine`。属既有 shutdown 时序（发 `!exit` — 400ms 读 — 关连接）与对端回写抢跑，与本次平台改动无关，未改。
