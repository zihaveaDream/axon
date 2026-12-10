# 被控端执行明细（v0.1.3 → v0.2.0）

- 日期：2026-12-03
- 目标版本：v0.2.0
- 状态：已实现并验证（macOS 真机与旧 agent 兼容未实测）
- 需求来源：被控时本机要能看到控制端做了什么，格式美化，并能显示谁在操作

## 1. 需求确认（用户选定）

| # | 项 | 结论 |
|---|---|---|
| 1 | `-trace` 默认开 | 是 |
| 2 | 输出回显 | 默认打字节数 + 退出码 + 前 10 行输出 |
| 3 | 审计文件 | 默认写 JSONL |
| 4 | 敏感参数脱敏 | 不做 |
| 5 | 显示谁在操作 | 做，需要新增控制端身份帧 |
| 6 | 命令确认/拦截 | 不做 |

## 2. 设计

### 2.1 事件与展示

按会话分节，事件流式追加（`┌─` 开、`├` 事件、`└─` 收口）：

```
┌─ 会话 #1  2026-12-03 19:45:11  来自 127.0.0.1:61975
│  agent 0.2.0 · 本机 <主机名>
│  操作人 alice@mac-ai（axon 0.2.0，来自 <主机名>）
├ 19:45:12  CMD #1  exit 0 · 14 B · 218 ms
│    $ whoami
│    <域>\<用户>
├ 19:45:12  UP    ✓ 完成  (22 B · 2 ms)  C:\probe\upload-src.txt
├ 19:45:12  RUN #2  exit 0 · 56 B · 431 ms
│    $ gv-2787059191.ps1（PowerShell，49 B）
├ 19:45:12  CD  C:\probe → C:\Windows
├ 19:45:12  DOWN  ✗ 失败  (0 B · <1 ms)  C:\Windows\not-exist.txt  open ...
└─ 19:45:12  #1 会话结束（收到 !exit）· 操作人 alice@mac-ai · 命令 2 · 脚本 1 · 上传 1 · 下载 1 · 心跳 0
```

- 事件类型：`CMD`、`RUN`、`CD`、`UP`、`DOWN`、`ERR`
- 心跳只计数（避免 15 秒一条刷屏），会话结束行汇总
- 命令/脚本的序号 `#N` 在同一会话内共用递增
- 颜色仅在真实终端启用；`os.Stderr` 被重定向时自动剥掉 ANSI

### 2.2 JSONL

默认文件名 `axon-agent-trace-<主机名>-<YYYYMMDD>.jsonl`（当前目录，不可写时退到 `%TEMP%`）。每行一个事件，字段稳定：

```json
{"ev":"session_open","sid":1,"peer":"127.0.0.1:64091","agent_ver":"0.2.0","host":"<主机名>","ts":"..."}
{"ev":"ctrl_identity","sid":1,"operator":"alice@mac-ai","ctrl_host":"<主机名>","ctrl_ver":"0.2.0","ts":"..."}
{"ev":"cmd","sid":1,"seq":1,"line":"whoami","exit":0,"out_bytes":14,"err_bytes":0,"ms":226,"preview":"<域>\\<用户>","ts":"..."}
{"ev":"upload","sid":1,"dest":"C:\\...\\upload-src.txt","bytes":22,"resumed":0,"ms":2,"ok":true,"msg":"","ts":"..."}
{"ev":"download","sid":1,"path":"C:\\Windows\\not-exist.txt","bytes":0,"ms":0,"ok":false,"msg":"open ...: The system cannot find the file specified.","ts":"..."}
{"ev":"session_close","sid":1,"reason":"收到 !exit","cmds":2,"scripts":1,"uploads":1,"downloads":1,"heartbeats":0,"ts":"..."}
```

### 2.3 控制端身份帧（谁在操作）

协议原来只有 agent → 控制端的 hello，控制端不向 agent 发任何东西，所以被控端无从知道操作人。新增 `0x51 CtrlHello`（控制端 → agent，JSON）：

```json
{"operator":"alice@mac-ai","host":"<主机名>","os":"windows","arch":"amd64","ver":"0.2.0","pid":1234,"local_time":"..."}
```

兼容性处理（必须做，否则会把旧 agent 踢下线）：

- 旧 agent 的 `switch` 走 `default` 分支直接断连，所以控制端**先看对端 hello 里的 `agent_version`**，只有 `major == 0 && minor >= 2` 才发。
- 判定用数字比较而不是字符串比较（`0.10.0` 会被字符串判成 `1`，测试已覆盖）。
- 旧扁平目录线的 `1.2.0` / `1.0.x` 一律不发。
- 对方不支持时控制端只记一条 `ctrl_identity_skipped` 事件；被控端显示 `操作人 ?`。

身份帧**只用于展示，不做鉴权**，`-operator` 可以被对方随意填写，README/SKILL 都已标明。

## 3. 改动

| 文件 | 内容 |
|---|---|
| `internal/trace/trace.go` | 新增：控制台渲染 + JSONL 审计 + 预览截断 + ANSI 开关 |
| `internal/trace/trace_test.go` | 新增：渲染/预览截断/JSONL 字段/字节格式化 |
| `internal/hello/ctrl.go` | 新增：`CtrlInfo`、`Marshal`/`UnmarshalCtrl`、`LocalCtrl`（默认 `用户@主机`） |
| `internal/proto/proto.go` | 新增 `MsgCtrlHello = 0x51` |
| `internal/session/session.go` | 新增 `SendCtrlIdentity`（单向，不等待应答） |
| `internal/controller/controller.go` | 新增 `sendIdentity` + `supportsCtrlHello` 门控；`Options` 增加 `Operator` / `Version` |
| `internal/controller/controller_test.go` | 新增：版本门控边界（含 `0.10.0` 与 `1.2.0`） |
| `internal/agent/agent.go` | 逐事件埋点：命令/脚本/切目录/上传/下载/心跳/错误；`RunBind` 会话编号；明细走 `trace.Tracer` |
| `cmd/axon/main.go` | 新增 `-trace`（默认 true）、`-trace-output`（10）、`-trace-log`（默认文件）、`-operator`；版本 0.2.0 |
| `cmd/axon/agent_flags.go`、`agent_mode_windows.go` | 透传 trace 参数 |
| `README.md` / `SKILL.md` / `AGENTS.md` | 新参数、事件表、协议 `0x51`、新包与"事件成对改"约定 |

顺带修的两处实现问题：

1. `agentSendFile` 原来把"业务失败"混在返回 error 里（error 只表示连接层问题），导致下载失败在明细里显示成成功；改为 `(size, failMsg, err)` 三段返回。
2. 上传格式少一个分隔符，显示成 `(22 B2 ms)`，已改为 `(22 B · 2 ms)`。

## 4. 验证

| 检查 | 结果 |
|---|---|
| `go build ./...` | exit 0 |
| `go vet ./...`（Windows / darwin arm64） | 均 exit 0 |
| `go test ./...` | `ok internal/controller`、`ok internal/progress`、`ok internal/trace` |
| 端到端（本机 bind ↔ connect） | 明细完整：会话头、操作人、`CMD #1 whoami`、`CD`、`UP`/`DOWN`、`RUN`、收口汇总 |
| 操作人显示 | 控制端 `-operator 'alice@mac-ai'` → 被控端打印 `操作人 alice@mac-ai（axon 0.2.0，来自 <主机名>）` |
| JSONL | 8~10 行/会话，`cmd` 事件含 `line`/`exit`/`out_bytes`/`ms`/`preview` |
| 失败路径 | 下载不存在文件时 `DOWN ✗ 失败 (0 B · <1 ms) ... The system cannot find the file specified.` |
| 输出截断 | `-trace-output 2` 时只回显 2 行并提示 `还有 N 行`（单测覆盖） |
| 颜色 | 重定向到文件时无 ANSI 转义（单测断言） |

## 5. 已知限制

- **未实测**：旧 agent（`0.1.3` / `1.2.0`）收到新版控制端时的降级路径——门控保证不发送，但没有真机跑过旧版本组合。
- **未实测**：macOS 控制端上报身份（代码路径与 Windows 一致，交叉编译 + `go vet` 通过）。
- 端口探活会留下「命令 0 · 对端断开」的空会话，属既有行为，只在文档里说明，未改。
- 明细里不脱敏（按需求），命令里带口令会原样落到控制台与 JSONL；需要时用 `-trace=false` 或 `-trace-log off`。
