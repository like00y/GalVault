# ADR-0002：`wsb.exe` 会话控制契约、目录混合桥接与注册表增量持久化规范

- **日期**：2026-11-27
- **状态**　已采纳，挂载约定于 v1.0.1 更新，决策三于 v1.2.8 修订。

> **v1.2.8 修订**　AppData 源头净化已取代早期方案。Roaming / Local 保留在沙盒原生位置，不再全局重定向，也不覆写 `APPDATA` 或 `LOCALAPPDATA`。历史验证数据只反映当时的实现。

## 背景

在 ADR-0001 确定采用 Windows 11 官方 `wsb.exe` CLI（`v0.8.114.0`）作为 v1.0 沙盒引擎后，我们通过 Stage 0 真机探路（详见 `docs/SPIKE_CHECKLIST.md`）对生命周期时序、JSON 输出格式、双显卡 `<vGPU>` 行为、干净沙盒 DLL 依赖、5 大存档目录文件锁及 `HKCU\Software` 注册表增量同步进行了完整实测，发现了若干若仅凭文档假设必踩的关键底层陷阱：

1. `wsb exec` 不转发沙盒内进程的 `stdout/stderr`，且宿主 `wsb.exe` 自身退出码恒为 `0`，真实退出码仅包含在 `--raw` JSON 的 `ExitCode` 字段中；
2. `wsb connect` 拉起的 `WindowsSandboxRemoteSession.exe` 会继承父进程标准流句柄，若宿主使用管道捕获输出会导致永久死锁；
3. 未执行 `wsb connect` 前不存在 `ExistingLogin` 会话（返回 `0x80070520`），且 `connect` 返回后仍需约 `2.3s ~ 5.8s` 完成 `WDAGUtilityAccount` 登录初始化；
4. 干净 Windows Sandbox 内未预装 `vcruntime140.dll`，默认动态 CRT 编译的 Rust 程序会以 `0xC0000135`（`-1073741515`）崩溃；
5. 活动用户会话下的 `AppData\Local`（786 个预置系统文件及锁定的 `UsrClass.dat`）与 `AppData\Roaming`（107 个预置系统文件及受保护目录）不可整目录替换为 Junction，否则会触发权限拒绝或将数百个系统文件混入存档仓污染快照与安全哨兵。

本 ADR 正式固化供下游 `galvault-core`、`WsbProvider` 与 `galvault-guest-agent` 直接照单实现的工程契约。

---

## 决策一：`wsb.exe` 命令序列与 JSON 解析契约（供 `WsbProvider` 实现）

### 1. 内联配置 XML 与固定挂载路径规范

`wsb start --config <xml> --raw` 的 `--config` 参数必须传入**单段内联 XML 字符串**（非文件路径）。普通游戏会话仅挂载下表中的目录，禁止挂载 `Games/`、`Profiles/` 根目录或宿主机用户目录。

> **v1.0.1 更新**　最初的三项挂载将启动清单放在可写档案仓。为防止沙盒改写启动指令，普通游戏会话改为 4 项最小挂载，新增只读的单游戏清单目录。两个启动阶段都从 `C:\GalVault\Spec\launch_spec.json` 读取清单，状态回执仍写入 `Profile`。历史快照由宿主机独占。

| 用途 | 宿主机路径 | 沙盒内固定路径（`<SandboxFolder>`） | 读写权限（`<ReadOnly>`） |
| :--- | :--- | :--- | :--- |
| 绿色运行库与小管家 | `<Vault>\RuntimePack` | `C:\GalVault\RuntimePack` | `true`（强制只读） |
| 当前游戏本体目录 | `<Vault>\Games\<GameID>` 或外部引用路径 | `C:\GalVault\Game` | 按 `SandboxPolicy.game_dir_read_only`（`true` / `false`） |
| 当前游戏专属档案仓 | `<Vault>\Profiles\<GameID>` | `C:\GalVault\Profile` | `false`（独占读写） |
| 单游戏启动清单 | `<Vault>\Specs\<GameID>` | `C:\GalVault\Spec` | `true`（强制只读） |

标准启动 XML 模板（所有未显式放行的外设重定向一律显式 `Disable`）：

```xml
<Configuration>
  <vGPU>Enable</vGPU> <!-- AutoVgpu 时为 Enable，SoftwareOnly 时为 Disable -->
  <Networking>Disable</Networking> <!-- 默认 Disable，仅单游戏显式开启时为 Enable -->
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <PrinterRedirection>Disable</PrinterRedirection>
  <ProtectedClient>Enable</ProtectedClient>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>...</HostFolder>
      <SandboxFolder>C:\GalVault\RuntimePack</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>...</HostFolder>
      <SandboxFolder>C:\GalVault\Game</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>...</HostFolder>
      <SandboxFolder>C:\GalVault\Profile</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>...</HostFolder>
      <SandboxFolder>C:\GalVault\Spec</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
</Configuration>
```

普通会话在 `wsb start --config` 中一次声明上述四个 `<MappedFolder>`。探路时还验证过 `wsb share` 动态追加目录的能力。隔离导入和补丁任务使用各自的挂载清单。

### 2. CLI 各子命令输出解析规则

| 命令 | 成功进程退出码 | `--raw` 标准输出格式 | 解析与调用强制约束 |
| :--- | :--- | :--- | :--- |
| `wsb start --config <xml> --raw` | `0` | `{"Id": "<uuid>"}` | 反序列化提取帕斯卡命名字段 `"Id"`。 |
| `wsb list --raw` | `0` | `{"WindowsSandboxEnvironments": [{"Id": "<uuid>"}]}` | 反序列化 `"WindowsSandboxEnvironments"` 数组。 |
| `wsb connect --id <id>` | `0` | 空字符串 `""` | **必须设置 `stdin/stdout/stderr` 全部为 `Stdio::null()`**，严禁使用 `Command::output()` 管道捕获，防止 `WindowsSandboxRemoteSession.exe` 继承句柄导致宿主机死锁。 |
| `wsb exec --id <id> -r <System\|ExistingLogin> -c <cmd> [-d <dir>] --raw` | `0`（命令启动成功）<br>`-2147023584`（`0x80070520` 会话未就绪） | `{"ExitCode": <i32>}` | 1. 宿主 `wsb.exe` 退出码为 `0` 仅代表 RPC 调度成功，被调用程序的真实退出码必须从 JSON `"ExitCode"` 读取；<br>2. 不转发沙盒内 `stdout`，详细回执通过 `C:\GalVault\Profile\agent_status.json` 交换。 |
| `wsb share ... --raw` | `0` | 空字符串 `""` | 判断进程退出码 `== 0` 即视为成功，禁止对空 `stdout` 做 JSON 解析。 |
| `wsb stop --id <id> --raw` | `0` | 空字符串 `""` | 判断进程退出码 `== 0` 即视为成功，停止后复查 `wsb list --raw` 确认实例已移除。 |

### 3. 标准启动与退出控制时序

1. **拉起实例**：执行 `wsb start --config <xml> --raw`（耗时约 `1.1s ~ 1.5s`），记录 `sandbox_id`。
2. **并行建连与系统级预装配**：
   - 以 `Stdio::null()` 启动 `wsb connect --id <id>`（约 `0.8s` 返回，后台拉起客户端窗口并触发 `WDAGUtilityAccount` 自动登录）；
   - **同时**执行 `wsb exec --id <id> -r System -c "C:\GalVault\RuntimePack\galvault-guest-agent.exe --phase system-setup --spec C:\GalVault\Spec\launch_spec.json" --raw`（`System` 上下文零等待立即可用，利用远程桌面登录的 `2~5s` 窗口期并行完成运行库/字体/解码器准备）。
3. **等待交互会话就绪并启动游戏**：
   - 对 `ExistingLogin` 执行退避轮询探测（每 `300ms` 执行一次轻量探测或直接调用 `guest-agent --phase launch-game --spec C:\GalVault\Spec\launch_spec.json`，若 `wsb.exe` 退出码为 `-2147023584` / `0x80070520` 则继续重试，总超时 `15s`）；
   - 会话就绪后，`guest-agent.exe` 在交互式桌面 `WinSta0\Default` 下完成目录桥接和注册表导入。游戏经 `CreateProcessW` 挂起创建，绑定关闭时终止进程树的 JobObject 后恢复主线程。代理持续跟踪初始进程退出码与 JobObject 活动进程总数，直到整棵进程树退出。
4. **退出回收**：
   - 当 `wsb exec -r ExistingLogin`（`launch-game` 阶段）返回（玩家正常关闭游戏，`guest-agent` 完成终态刷盘退出），**或**宿主机轮询发现用户直接关闭了沙盒窗口，宿主机调用 `wsb stop --id <id> --raw`（约 `0.8s ~ 1.0s`）彻底销毁沙盒，随后触发安全哨兵扫描与自动快照。

---

## 决策二：`galvault-guest-agent.exe` 零依赖无黑框构建规范

1. **强制静态链接 CRT**：必须为 `galvault-guest-agent` 启用 `target-feature = ["+crt-static"]`（例如通过 `.cargo/config.toml` 或构建配置），彻底消除对 `vcruntime140.dll` 的外部依赖，防止在纯净沙盒内触发 `0xC0000135`（`-1073741515`）。
2. **强制 Windows 子系统**：源码入口声明 `#![windows_subsystem = "windows"]`（实测 `GetConsoleWindow() == 0`），调用外部命令行工具（如 `reg.exe`、`regsvr32.exe`、`cmd.exe`）时统一附加 `CREATE_NO_WINDOW`（`0x08000000`）标志，确保全程 100% 零黑框闪烁。

---

## 决策三：存档目录「分层混合桥接方案（Hybrid Save Bridge）」

沙盒内持久化目标统一位于 `C:\GalVault\Profile\Saves\` 下的 5 个标准子目录：
- `AppData_Roaming`
- `AppData_Local`
- `AppData_LocalLow`
- `Documents`
- `SavedGames`

### v1.2.8 修订后的桥接范围

旧方案将 `AppData` 和 `Local AppData` 两个 Shell 文件夹重定向到存档仓，并覆写游戏子进程的 `APPDATA` / `LOCALAPPDATA`。这会让桌面壁纸、库文件和系统缓存与存档混在一起。上述两项做法自 v1.2.8 起均已撤销。

1. **保留原生路径。** `guest-agent` 在 `ExistingLogin` 下先按策略设置沙盒任务栏，再采集 Roaming / Local 基线。两者均不做全局目录联接、注册表重定向或子进程环境变量覆写。
2. **恢复和归档游戏数据。** 对合规的历史厂商子目录逐个建立联接，回填顶层散档。游戏运行时约 5 秒进行首轮增量归档，退出时再处理变化。v1.2.9 在历史目录冲突或无法核验时阻断启动，避免本局写进未接通的目录。
3. **保留其余三类整目录桥接。** `Documents`、`Saved Games` 和 `AppData\LocalLow` 仍使用 Shell 文件夹重定向和目录联接，分别指向 `Documents`、`SavedGames`、`AppData_LocalLow` 槽位。

旧仓的 15 棵桌面杂物子树在宿主机按已知路径和文件名识别。未知条目保留，导入存档和恢复快照时只扫描。详见[安全模型](../SECURITY_MODEL.md)。

---

## 决策四：`HKCU\Software` 基线过滤与增量持久化算法

1. **系统内置噪音键过滤白名单**：
   - `HKCU\Software` 顶层永久忽略列表（大小写不敏感）：
     `["appdatalow", "changetracker", "classes", "google", "microsoft", "policies", "registeredapplications"]`
   - 针对 32 位老游戏常用的 `HKCU\Software\Wow6432Node`：不直接整棵导出，而是对其**二级子键**采用相同的基线差集算法（忽略其中的 `Classes`、`Microsoft`、`Policies` 等系统内置项）。
2. **启动恢复与基线快照时序**：
   - **Step A（采集干净基线）**：在刚进入 `ExistingLogin`、**尚未导入历史 `game_hkcu.reg`** 前，枚举并记录当前 `HKCU\Software` 顶层子键集合 `BaselineTop` 及 `HKCU\Software\Wow6432Node` 子键集合 `BaselineWow64`（确保后续导入的历史游戏键也会被视为“非基线游戏键”，在本次修改后继续被纳入增量导出！）。
   - **Step B（导入历史注册表）**　v1.2.9 起，先从 `game_hkcu.reg` 中筛出允许追踪的注册表节，再通过 `reg.exe import` 导入临时文件 `history.reg`。仅在成功后标记历史导入完成。
3. **运行期定时增量同步与终态原子刷盘**：
   - 游戏运行期间每 **30 秒**（及收到退出信号 / 游戏进程树结束时）执行一次增量扫描：
     - 找出 `(CurrentTop - BaselineTop - SystemIgnoreList)` 以及 `Wow6432Node` 下对应的差集游戏厂商子键；
     - 若差集非空，逐个调用 `reg.exe export "<KeyPath>" "<TempFile>" /y`（UTF-16LE 带 BOM），将首个导出文件的完整头部 `Windows Registry Editor Version 5.00` 与后续导出文件剥离首行后的正文拼接写入临时文件 `C:\GalVault\Profile\Registry\game_hkcu.reg.tmp`；
     - 调用 `sync_all` 刷盘后原子覆盖重命名为 `C:\GalVault\Profile\Registry\game_hkcu.reg`，防止刷盘中途断电或强关损坏历史注册表文件。

---

## 理由与影响

- **消除所有跨进程盲区**：明确了 `wsb exec` 无 stdout 转发与 `wsb connect` 句柄继承死锁两大底层机制，避免 `WsbProvider` 出现隐蔽挂起或 JSON 解析崩溃。
- **双显卡测试**中，启用 `<vGPU>Enable</vGPU>` 后，沙盒通过 `vrd.sys` 同时识别了外接独显与集成核显。宿主机无需绑定固定显卡。设置 `<vGPU>Disable</vGPU>` 后，测试会话使用 WARP 软件渲染。
- **存档桥接测试**覆盖 5 类存档路径。在该次强关测试中，1 MB 样本写入后的 SHA-256 与原值一致，预置的 `AppData` 系统文件未混入存档仓。
