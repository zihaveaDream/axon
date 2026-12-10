# 误删防护（v0.2.0 → v0.3.0）

- 日期：2026-12-03
- 目标版本：v0.3.0
- 状态：已实现并验证（端到端实测覆盖拦截、放行、备份、只读）
- 动机：怕控制端（尤其是替人动手的 AI）误删本机文件

## 1. 需求与约束落地

| 约束 | 实现 |
|---|---|
| `-protect` 用目录前缀匹配，不用 Glob | `internal/guard.normalize` + `isUnder`，按目录边界前缀比对（`documents2` 不算 `documents`） |
| 匹配前路径归一化 | 展开 `%VAR%` / `$env:VAR` → 相对路径按 agent CWD 补全 → `filepath.Clean` → 分隔符统一 → 转小写 |
| 默认保护目录 | `%USERPROFILE%\{Desktop,Documents,Pictures,Downloads}` + `C:\Windows` + 盘符根直接删除 |
| 动词表补 PowerShell 别名与截断 | `ri/mi/clc/sc/rni`、`Remove-Item/Clear-Content/Set-Content/Out-File/Move-Item/Rename-Item`、重定向 `>` |
| `-EncodedCommand` 解码后预检 | 支持 `-encodedcommand/-enc/-ec/-e`，UTF-16LE Base64 解码后跑同一套规则；解不出则拦 |
| 相对路径结合 CWD | `del *`、`*.docx`、`.` 按 agent 当前工作目录解析成绝对路径再比对 |
| `cd` / `Set-Location` 混拼高危动词 | 直接拦（`cmd_cwd_mix`），不猜目标 |
| 脚本预检 | `agentRunScript` 前对脚本文本跑同一套扫描 |
| 上传覆盖默认备份 | `backupIfExists` → `<name>.bak.<YYYYMMDDHHMMSS>`；改名失败直接拒收 |
| `-readonly` 边界 | 脚本、上传整体禁用；命令只放行白名单，且含 `& && || > >> ; \` $(` 一律拦 |
| 拦截事件入 JSONL | `ev=guard_block`，字段 `mode/cmd/path/rule`；控制台同时打 `BLOCK` 行 |
| 退出码 | 命令与脚本拦截回 `-2`（`guard.ExitBlocked`），与控制端 `-1` 区分 |

## 2. 规则表

| rule | 触发条件 |
|---|---|
| `protected_path` | 删除/移动/覆盖类动词的目标落在保护目录内 |
| `drive_root_delete` | 目标是盘符根（`C:\`、`D:\*`） |
| `redirect_truncate` | 单个 `>` 覆盖到保护目录内的文件（`>>` 不算） |
| `cmd_cwd_mix` | 同一条命令里同时出现 `cd`/`pushd`/`Set-Location` 与删除动词 |
| `ps_encoded_undecodable` | 有 `-enc*` 参数但解不出明文 |
| `readonly_metachar` | 只读模式下命令含 `& && || > >> ; \` $(` |
| `readonly_not_allowlisted` | 只读模式下命令不在白名单 |
| `readonly_script` | 只读模式下请求执行脚本 |
| `readonly_upload` | 只读模式下请求上传文件 |

## 3. 改动

| 文件 | 内容 |
|---|---|
| `internal/guard/guard.go` | 新增：归一化、前缀匹配、动词表、段切分、`-EncodedCommand` 解码、只读白名单 |
| `internal/guard/guard_test.go` | 新增：12 组用例（见第 4 节） |
| `internal/agent/agent.go` | `state.guard`/`noBackup`；命令、脚本、上传三处拦截；`backupIfExists` 覆盖前备份；上传明细保留备份提示 |
| `internal/agent/agent_test.go` | 新增：备份改名 / 无目标不备份 / 备份失败报错且原文件不动 |
| `internal/trace/trace.go` | 新增 `GuardBlock`（控制台 `BLOCK` 行 + `ev=guard_block`） |
| `cmd/axon/main.go` | 新增 `-guard`（默认开）、`-protect`（可重复）、`-readonly`、`-no-backup`；版本 0.3.0 |
| `cmd/axon/agent_flags.go`、`agent_mode_windows.go` | 参数透传 |
| `README.md` / `SKILL.md` / `AGENTS.md` | 误删防护章节、参数表、规则与局限、新包与「防护规则要带单测」约定 |

## 4. 单测清单（对应约束 5）

| 用例 | 覆盖点 |
|---|---|
| `TestNormalize` | 大小写、`/` 与 `\`、`..`、`%USERPROFILE%`、`$env:`、相对路径按 CWD 补全 |
| `TestIsUnderRespectsDirectoryBoundary` | 前缀匹配的目录边界（`documents2` 不误判） |
| `TestBlockDeleteWildcardInProtectedCwd` | CWD 在保护目录内执行 `del /f /s /q *` |
| `TestPowerShellAliasesBlocked` | `ri` / `clc` / `sc` / `Out-File` / `mi` / `Remove-Item -Recurse -Force` |
| `TestCmdScQueryAllowed` | cmd 下的 `sc query` 不误伤 |
| `TestRedirectTruncate` | `>` 截断受保护文件；`>>` 与普通目录放行 |
| `TestEncodedCommand` | 解码后命中拦截 / 解码后只读命令放行 / 非法负载保守拦截 |
| `TestCwdMixBlocked` | `cd X && del *`、`Set-Location; Remove-Item *` |
| `TestDriveRootDelete` | `del /f /s /q C:\`、`rd /s /q D:\*` |
| `TestUnprotectedDeleteAllowed` | 非保护目录删除、`dir`、`robocopy /mir` 到安全目录均放行（防空拦） |
| `TestRobocopyMirrorIntoProtected` | `/mir` 写入保护目录 |
| `TestReadOnlyMetachar` | `dir & del` 拦、`dir` 放行、`type a > b` 拦、`ps: Get-ChildItem` 放行、`ps: Remove-Item` 拦 |
| `TestReadOnlyBlocksScript` | 只读模式脚本拒绝 |
| `TestScriptScan` | 普通脚本放行；含保护目录删除的脚本拦；脚本里 `ri *` 按 CWD 解析 |
| `TestDisabledGuardAllowsAll` | `-guard=false` 时不拦任何东西 |
| `TestDecisionMessageMentionsRule` | 拒绝回执带 `-2`、规则名、说明 |
| `TestBackupIfExistsRenamesOriginal` | `<name>.bak.<YYYYMMDDHHMMSS>` 生成、原文件被移走、内容保留 |
| `TestBackupIfExistsNoop` | 目标不存在时不产生多余 `.bak` |
| `TestBackupIfExistsAvoidsOverwritingPreviousBackup` | 同名备份已存在时自动换名 `-1`，不覆盖旧备份 |
| `TestBackupIfExistsFailsWhenAllNamesTaken` | 10 个候选名全占满 → 报错，原文件保持原位 |

## 5. 实测（本机 bind ↔ connect）

```
# 自定义保护目录 -protect .tmp\mac-plan\protect-demo
PS > del /f /s /q C:\...\protect-demo\keep.txt
[exit -2]
PS > ps: ri C:\...\protect-demo\keep.txt
已拒绝执行（退出码 -2）
  规则: protected_path
  路径: c:\users\...\.tmp\mac-plan\protect-demo\keep.txt
  说明: ri 命中受保护目录 c:\users\...\.tmp\mac-plan\protect-demo
[exit -2]
PS > type C:\...\protect-demo\keep.txt          # 只读放行
important data
PS > !upload ... protect-demo\keep.txt          # 第 1 次：正常落盘
PS > !upload ... protect-demo\keep.txt          # 第 2 次：覆盖前生成 .bak
keep.txt exists=True   bak count=1
```

被控端控制台同时记录：

```
├ 23:11:10  BLOCK  guard  protected_path
│    $ del /f /s /q C:\...\keep.txt
│    路径 c:\...\keep.txt
```

`-readonly` 实例：

```
├ 23:11:13  CMD #1  exit 0 · 7 B · 186 ms        # dir 放行
├ 23:11:13  BLOCK  readonly  readonly_metachar   # dir & del C:\temp\x.txt
├ 23:11:13  BLOCK  readonly  readonly_script     # !run
├ 23:11:13  BLOCK  readonly  readonly_upload     # !upload
```

## 6. 实现中发现的坑

- **Windows 上 `os.Rename` 会直接替换同名目标**（底层 `MoveFileEx` + `MOVEFILE_REPLACE_EXISTING`）。
  最初的 `backupIfExists` 只用一次 `Rename`，同一秒内第二次覆盖会把上一份 `.bak` 静默冲掉——已改成“先探目标是否存在，重名加 `-1`…`-9` 后缀，全部占满则报错拒收”，并补了两个单测盖住。
- 一开始用 `regexp` 解环境变量与 `-EncodedCommand`，编译后二进制凭空大了 300KB；改成手写扫搮后只涨 ~48KB。

## 7. 局限（不要误解）

- 预检是启发式的，挡不住刻意绕过：变量拼接、`cmd /c` 套一层、先下载脚本再执行、外部程序内部删文件。
- 真正「删不掉」要落在系统层：受限账户跑 agent、目录只给读权限、卷影副本/文件历史。
- 上传到保护目录在 `-guard` 模式下**不拦**（按规格只做备份），只有 `-readonly` 才整体禁用上传。
- 未实测：macOS 控制端侧的拦截回执展示（代码路径与 Windows 一致，`go vet` 通过）。

## 8. 核验后修复（第一轮）

代码核验指出的 4 个边界漏洞与 3 个小细节已全部修复，`internal/guard/guard.go` 相对第一版 +114/−26 行，单测从 17 个增至 24 个。

| # | 修复点 | 关键实现 | 用例 |
|---|---|---|---|
| 1 | 引号内空格被拆散 | `tokenize` 单/双引号状态机；`expandQuoted` 区分“引号内是命令”与“引号内是带空格路径” | `TestQuotedPathWithSpaces` |
| 2 | 无 `ps:` 前缀的 PowerShell 调用绕过 | `detectPSMode` 认 `powershell` / `powershell.exe` / `pwsh`；`-enc` 无条件解码 | `TestPowerShellInvocationWithoutPSPrefix`、`TestEncodedCommandWithoutPSPrefix` |
| 3 | 只读模式漏 `|` 与换行 | `shellMeta` 补 `|`、`\r`、`\n`；白名单移除 `route` / `arp` | `TestReadOnlyPipeAndNewline`、`TestReadOnlyRouteArpNotAllowlisted` |
| 4 | 多行脚本误杀 | `splitSegments` 按换行切段 | `TestScriptMultilineSegments` |
| 5a | `C:\*.*` 未识别为盘符根 | `isDriveRoot` 补 `\*.*` 前缀剥离，删死代码 | `TestDriveRootWildcardDotStar` |
| 5b | `-Path:C:\x` 被当开关丢弃 | `stripSwitch` 取冒号后的值 | `TestStripSwitchColonParameter` |
| 5c | 备份成功但回执没提备份名 | 新增 `successMessage`，回执带“原文件已备份为 …” | `TestSuccessMessageIncludesBackupNote` |

端到端复验（带空格的保护目录 `.tmp\mac-plan\protect demo`）：

```
del /f /s /q "C:\...\protect demo\my file.txt"   → [exit -2]，文件仍在
ps: gci C:\Windows | ri C:\temp\x.txt            → BLOCK readonly_metachar
echo y | del C:\temp\a.txt                       → BLOCK readonly_metachar
route print                                      → BLOCK readonly_not_allowlisted
```

## 9. 核验第二轮：`-e` 的误杀

上一轮把 `-e` 的解码改成无条件执行后，非 PowerShell 命令里的 `-e` 被误杀（`procdump -e -ma …`、`netstat -e`、`pip install -e .`、`node -e`）——它们会被当成无法解码的 `-EncodedCommand`。

现在的规则：

| 参数 | 是否要求 PowerShell 语义 | 理由 |
|---|---|---|
| `-encodedcommand` | 否（无条件检查） | 长名无歧义 |
| `-enc` / `-ec` | 否 | 基本只出现在 PS 命令里 |
| `-e` | **是**（仅 `detectPSMode` 为真时） | 单字母太常见，`procdump -e`、`netstat -e`、`pip install -e`、`node -e` 都会被误判 |

实现上新增 `matchEncodedFlag(tok) (isFlag, needPS bool)`，`hasEncodedFlag` 与 `decodeEncoded` 共用它，避免两处判定不一致。

新增用例 `TestBareDashENotTreatedAsEncodedInNonPS`：4 条非 PS 命令（含只读模式下的 `netstat -e`）必须放行；`ps: powershell -e <b64>` 仍要拦；`tool -enc !!!bad!!!` 仍按 `ps_encoded_undecodable` 拦。
