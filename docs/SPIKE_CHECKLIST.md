# Stage 0 底层真机验证清单（Spike Checklist）

> **历史记录**　本文只保留 Stage 0 探路结果。早期全局 AppData 桥接已被 v1.2.8 源头净化架构取代，当前实现见 [ADR-0002](ADR/0002-wsb-session-and-persistence.md)。

本文记录开发初期在 Windows 11 双显卡环境中使用 `wsb.exe v0.8.114.0` 完成的 6 项验证。会话标识以占位符表示，耗时仅反映当时的测试环境。当前挂载与持久化约定见 [ADR-0002](ADR/0002-wsb-session-and-persistence.md)。

---

## 验证项清单

- [x] **S1：生命周期与 JSON 控制验证**
  - 测试 `wsb start --config <xml> --raw` 返回的精确 JSON 结构与 `Id` 字段名。
  - 测试 `wsb list --raw` 与 `wsb stop --id <id>` 是否能稳定拉起并彻底回收沙盒、无僵尸进程。
  - 确认在 `wsb start` 之后不调用 `wsb connect` 时，`ExistingLogin` 会话是否已就绪，还是必须先 `wsb connect` 才有活动用户会话。

- [x] **S2：目录挂载权限与越界隔离验证**
  - 测试通过 `.wsb` XML 与 `wsb share` 两种方式挂载宿主机目录。
  - 验证只读目录（`allow_write = false`）在沙盒内写入时被准确拒绝。
  - 验证断网配置（`<Networking>Disable</Networking>`）下沙盒内无法访问外网和宿主机局域网。

- [x] **S3：双权限无黑框执行验证**
  - 测试 `wsb exec --id <id> -r System` 与 `-r ExistingLogin` 调用我们的最小原型 `galvault-guest-agent.exe`（探针程序）。
  - 确认编译为 `#![windows_subsystem = "windows"]` 且开启静态 CRT（`+crt-static`）的 Rust 程序在沙盒内零外部依赖正常执行，且全程不弹黑色命令行窗口。

- [x] **S4：外接独显与集成核显的 vGPU 实测**
  - 在 `<vGPU>Enable</vGPU>` 下，进入沙盒查询 `Win32_VideoController` 与 DirectX 硬件加速状态，确认沙盒能同时识别外接独显与集成核显。
  - 对比开启 vGPU 与关闭 vGPU（纯软件渲染）下的启动耗时与图形基础测试表现。

- [x] **S5：目录联接（Junction）跨宿主实时保档与强关防丢档验证**
  - 在沙盒内对比测试 `(a) mklink /J`、`(b) mklink /D` 与 `(c) User Shell Folders + 环境变量重定向`，摸清 5 大标准存档目录的系统文件锁情况，验证「分层混合桥接方案」对 Win32 API 及硬编码路径的透明读写与 `.tmp -> .dat` 原子覆盖支持。
  - 写入 64KB 模拟存档与 1MB 二进制测试存档后**零延迟直接 `wsb stop` 强关沙盒**，宿主机侧 SHA-256 逐字节比对确认 100% 完好无损。

- [x] **S6：注册表基线比对与增量持久化验证**
  - 在沙盒内采集干净 `HKCU\Software` 基线（摸清默认 8 个系统顶层子键）→ 写入日文、简体中文、`DWORD` 与 `Binary` 键值 → 增量导出 UTF-16LE 带 BOM 的 `.reg` 到挂载目录 → 彻底关闭沙盒。
  - 重新开启全新沙盒并导入该 `.reg`，确认日文、中文及二进制键值 100% 原样恢复且零乱码。

---

## 历史实测结论

### S1：生命周期、JSON 契约与会话就绪时序

1. **CLI 版本与完整命令集**：
   - `wsb --version` 输出：`0.8.114.0`（Windows 11 沙盒镜像）。
   - 子命令参数摘要：
     - `wsb start [-c|--config <inline_xml>] [--id <id>] [--raw]`（注意：`--config` 接收**内联 XML 字符串**，而非 `.wsb` 文件路径）。
     - `wsb list [--raw]`
     - `wsb share --id <id> -f|--host-path <path> [-s|--sandbox-path <path>] [-w|--allow-write] [--raw]`（默认只读，加 `-w` 开启读写）。
     - `wsb exec --id <id> -c|--command <cmd> [-d|--working-directory <dir>] -r|--run-as <ExistingLogin|System> [--raw]`
     - `wsb connect [--id <id>] [--raw]`
     - `wsb stop --id <id> [--raw]`
     - `wsb ip --id <id> [--raw]`

2. **JSON 返回样例与耗时**：
   - **启动沙盒**（实测耗时：`1445 ms` @ `vGPU=Enable`；`1093 ~ 1165 ms` @ `vGPU=Disable`；`1092 ms` @ `vGPU=Default`）：
     ```json
     {
       "Id": "<SessionID>"
     }
     ```
     *(关键字段名为帕斯卡大小写 `Id`)*
   - **枚举运行中沙盒**（`wsb list --raw`）：
     ```json
     {
       "WindowsSandboxEnvironments": [
         {
           "Id": "<SessionID>"
         }
       ]
     }
     ```
     无实例运行时返回：`{"WindowsSandboxEnvironments": []}`。
   - **执行命令**（`wsb exec --id <id> -r System -c "cmd.exe /c exit /b 42" --raw`）：
     ```json
     {
       "ExitCode": 42
     }
     ```
     - **踩坑发现 1（无 stdout 转发）**：`wsb exec` **不会**将沙盒内被调用进程的标准输出/标准错误回传到宿主机管道（不加 `--raw` 仅打印 `已退出进程，代码: <code>`，加 `--raw` 仅返回 `{"ExitCode": <code>}`，且 `wsb.exe` 自身进程退出码恒为 `0`）。因此宿主机与 `guest-agent` 的结构化状态交互必须通过 `ExitCode` + 挂载目录共享 JSON 文件（如 `C:\GalVault\Profile\agent_result.json`）完成。
   - **挂载 / 连接 / 停止的 `--raw` 输出**：
     - `wsb share --raw`、`wsb connect --raw`、`wsb stop --raw` 成功时进程退出码为 `0`，**标准输出为空字符串 `""`**（非 `{}`，`WsbProvider` 不可对其强行 `serde_json::from_str`）。
     - `wsb stop --id <id> --raw` 实测耗时 **`787 ~ 1017 ms`**，停止后 `wsb list --raw` 立即归零，宿主机关联进程（`vmmemWindowsSandbox`、`WindowsSandboxRemoteSession`）全部自动干净退出，零僵尸残留。

3. **会话就绪时序与 `wsb connect` 句柄继承死锁红线**：
   - **`System` 会话**：在 `wsb start` 返回瞬间**立即可用（0 等待）**。
   - **`ExistingLogin` 会话**：在调用 `wsb connect` 之前（无论立即执行还是等待 3 秒后执行），调用 `wsb exec -r ExistingLogin` **100% 失败**，进程退出码为 `-2147023584`（`0x80070520` `ERROR_NO_SUCH_LOGON_SESSION`），错误信息：`指定的登录会话不存在。可能已被终止。 (0x80070520)`。
   - **`wsb connect` 行为与重大防死锁红线**：
     - `wsb connect --id <id>` 本身在 **`~810 ms`** 内即退出并在后台拉起远程桌面窗口进程 `WindowsSandboxRemoteSession.exe`。
     - **踩坑发现 2（管道句柄继承死锁）**：被 `wsb connect` 拉起的 `WindowsSandboxRemoteSession.exe` 会继承 `wsb.exe` 的 `stdout/stderr` 句柄！若宿主机使用管道捕获（如 PowerShell `2>&1 | Out-Null` 或 Rust `Command::output()` 默认 `Stdio::piped()`），父进程会因管道写端未关闭而**永久阻塞死锁直到沙盒窗口关闭**。因此 `WsbProvider` 调用 `wsb connect` 时**必须将 `stdin`、`stdout`、`stderr` 全部显式设为 `Stdio::null()`**。
   - **最佳启动顺序**：
     1. `wsb start --config <xml> --raw` 获取 `Id`；
     2. 以 `Stdio::null()` 调用 `wsb connect --id <id>` 触发后台 `WDAGUtilityAccount` 远程会话登录（实测从调用 `connect` 到 `ExistingLogin` 就绪需 **`2326 ~ 5829 ms`**），**并行**调用 `wsb exec --id <id> -r System` 执行系统级环境装配（完美隐藏登录等待耗时）；
     3. 轮询探测（每 `300ms` 重试 `wsb exec -r ExistingLogin`，忽略 `0x80070520`，超时阈值 `15s`）确认交互式桌面 `WinSta0\Default` 就绪后，调用 `wsb exec -r ExistingLogin` 拉起 `guest-agent.exe` 与 GUI 游戏。

---

### S2：目录挂载权限与断网隔离实测

1. **两种挂载方式验证**：
   - 内联 XML `<MappedFolders>`（自定义 `<SandboxFolder>` 映射至 `C:\GalVault\RuntimePack`、`C:\GalVault\Game`、`C:\GalVault\Profile`）与运行态动态命令 `wsb share --id <id> -f <host> -s <sandbox> [-w]` 均 100% 正常工作。
   - 容器内 `fsutil reparsepoint query C:\GalVault\Profile` 返回 `Error 4390: The file or directory is not a reparse point`，表明挂载目录由容器文件系统过滤驱动直接呈现在命名空间内，兼容性极佳。

2. **只读挂载拒绝写入错误码**：
   - 对 `<ReadOnly>true</ReadOnly>`（如 `C:\GalVault\RuntimePack`、`C:\GalVault\Game`）及不带 `-w` 的 `wsb share` 目录尝试新建文件或追加修改已有文件时，即使在 `SYSTEM` 权限下也被内核严格拦截：
     - `.NET` 异常类型：`System.UnauthorizedAccessException`
     - `HRESULT`：**`0x80070005`**
     - Win32 原生错误码：**`5` (`ERROR_ACCESS_DENIED`)**
   - 对 `<ReadOnly>false</ReadOnly>` 与 `wsb share -w` 目录读写、创建嵌套目录、重命名均正常。

3. **强制断网隔离验证（`<Networking>Disable</Networking>`）**：
   - `wsb ip --id <id> --raw` 直接报错退出：`找不到网络。 (0x803B0001)`（退出码 `-2143617023`）。
   - 沙盒内 `Get-NetAdapter` 所有网卡状态均为 `Not Present`，`Get-NetIPAddress` 仅存在回环地址 `127.0.0.1` 与 `::1`。
   - 测试中，对外部 DNS 服务（端口 53）和局域网网关（端口 80）的访问均被立即阻断。
     - `ping` 退出码：`1`
     - Winsock 原生错误码：**`10051` (`WSAENETUNREACH` — 网络不可达)**。

---

### S3：双权限无黑框执行与静态 CRT 铁律

1. **踩坑发现 3（干净沙盒缺失 `vcruntime140.dll`）**：
   - 默认动态链接 MSVC CRT 编译的 Rust 程序在干净沙盒内执行时立即崩溃退出，`wsb exec --raw` 返回 **`{"ExitCode": -1073741515}`**（即 **`0xC0000135` `STATUS_DLL_NOT_FOUND`**，因沙盒纯净系统未预装 VC++ 运行库）。
   - 使用 **`-C target-feature=+crt-static`** 静态链接 CRT 编译的 `#![windows_subsystem = "windows"]` 单文件探针（`284 KB`）在 `System` 与 `ExistingLogin` 下均 **100% 零依赖直接运行成功（`ExitCode = 0`）**。
   - **强制规范**：`apps/guest-agent` 必须配置静态 CRT 编译（`+crt-static`）。

2. **`System` vs `ExistingLogin` 实测上下文对比**：

| 指标 | `-r System` | `-r ExistingLogin`（`wsb connect` 后） |
| :--- | :--- | :--- |
| `SessionId` | `0` | `1` |
| `GetConsoleWindow()` | `0`（100% 零黑框） | `0`（100% 零黑框） |
| `WindowStation \ Desktop` | `Service-0x0-3e7$\Default` | `WinSta0\Default`（交互式桌面，GUI 窗口正常显示 `IsWindowVisible=1`） |
| `GetUserNameW` | `SYSTEM` | `WDAGUtilityAccount`（自带管理员令牌 `IsAdmin=true`） |
| `USERPROFILE` | `C:\Windows\system32\config\systemprofile` | `C:\Users\WDAGUtilityAccount` |
| `APPDATA` | `...\systemprofile\AppData\Roaming` | `C:\Users\WDAGUtilityAccount\AppData\Roaming` |
| `LOCALAPPDATA` | `...\systemprofile\AppData\Local` | `C:\Users\WDAGUtilityAccount\AppData\Local` |
| `CSIDL_PERSONAL` (Documents) | `<HRESULT 0x80070002>`（不存在） | `C:\Users\WDAGUtilityAccount\Documents` |
| `FOLDERID_LocalAppDataLow` | `...\systemprofile\AppData\LocalLow` | `C:\Users\WDAGUtilityAccount\AppData\LocalLow` |
| `FOLDERID_SavedGames` | `<HRESULT 0x80070002>`（不存在） | `C:\Users\WDAGUtilityAccount\Saved Games` |

---

### S4：外接独显与集成核显的 vGPU 实测

测试时宿主机的集成核显与外接独显（eGPU）均在线。下表保留三种模式下的识别结果和启动耗时。

| 配置值 | `wsb start` 耗时 | 沙盒内 `Win32_VideoController` 识别结果 | `dxdiag` 渲染能力摘要 |
| :--- | :--- | :--- | :--- |
| `<vGPU>Enable</vGPU>` | `1445 ms` | 集成核显、外接独显和远程显示适配器 | `vrd.sys` 将两块显卡分别识别为集成显卡和可拔插独显，均支持 DirectX 12 及 DXVA2 硬解。 |
| `<vGPU>Default</vGPU>` | `1092 ms` | 与 `Enable` 相同 | 测试环境默认开启 vGPU。为避免系统策略差异，建议显式指定 `Enable` 或 `Disable`。 |
| `<vGPU>Disable</vGPU>` | `1093 ~ 1165 ms` | 仅远程显示适配器 | 仅使用 WARP 进行 CPU 软件渲染，未枚举到宿主机的两块显卡。 |

---

### S5：目录桥接方案对比实测与强关防丢档验证

1. **三种桥接原语底层可行性实测**：
   - **(a) `mklink /J`（目录联接）**：指向 `C:\GalVault\Profile\Saves\*` 创建成功（`ExitCode = 0`），多级子目录创建、写入、`.tmp -> .dat` 原子覆盖重命名（`MoveFile`）、目录枚举 100% 透明通过。
   - **(b) `mklink /D`（目录符号链接）**：因 `WDAGUtilityAccount` 在沙盒内默认持有管理员权限，`System` 与 `ExistingLogin` 均可直接创建且读写透明；但 `mklink /J` 对老式 Win32 程序兼容性更纯粹且不依赖符号链接评估策略，优先选用 Junction。
   - **(c) `User Shell Folders` + `Shell Folders` 注册表重定向 + 子进程环境变量注入**：修改 `HKCU\...\Explorer\User Shell Folders` 与 `Shell Folders` 后**无需重启 `explorer.exe`**，新拉起的游戏进程调用 `SHGetFolderPathW`（`CSIDL_APPDATA` / `CSIDL_LOCAL_APPDATA` / `CSIDL_PERSONAL`）与 `SHGetKnownFolderPath`（`FOLDERID_LocalAppDataLow` / `FOLDERID_SavedGames`）**100% 立即返回 `C:\GalVault\Profile\Saves\*`**。

2. **踩坑发现 4（5 大标准目录的真实系统锁与系统垃圾文件实测）**：
   - 在活动用户会话下实测直接重命名替换 5 大目录：
     - `Documents`（预置 4 个空配置项）：**无锁，可直接替换为 `mklink /J`**。
     - `Saved Games`（预置 1 个配置项）：**无锁，可直接替换为 `mklink /J`**。
     - `AppData\LocalLow`（预置 0 文件）：**无锁，可直接替换为 `mklink /J`**。
     - `AppData\Roaming`（预置 **107 个**系统文件）：**被 `Start Menu\程序` 权限拒绝，不可整目录替换**！
     - `AppData\Local`（预置 **786 个**系统文件及锁定的 `UsrClass.dat`）：**被系统占用锁死，绝不可整目录替换**（否则不仅报 `Access Denied`，还会把数百个系统文件灌入宿主机存档仓并误触异常文件安全哨兵）！

3. **最终定稿最优方案：「分层混合桥接方案（Hybrid Save Bridge）」**：
   - **层 1（API 与环境变量级全覆盖）**：`guest-agent` 更新 `User Shell Folders` 与 `Shell Folders` 全部 5 项指向 `C:\GalVault\Profile\Saves\{AppData_Roaming,AppData_Local,AppData_LocalLow,Documents,SavedGames}`，并在启动游戏子进程时仅对该子进程环境块注入 `APPDATA=C:\GalVault\Profile\Saves\AppData_Roaming` 与 `LOCALAPPDATA=C:\GalVault\Profile\Saves\AppData_Local`（不污染沙盒系统进程）。
   - **层 2（物理路径 `mklink /J` 兜底）**：
     - 对无锁的 `Documents`、`Saved Games`、`AppData\LocalLow` 直接重命名原目录并建立整目录 `mklink /J`；
     - 对 `AppData\Roaming` 与 `AppData\Local` 保持原系统目录不动，将 `Saves\AppData_Roaming\*` 与 `Saves\AppData_Local\*` 中已有的游戏厂商子目录逐一在原路径下建立**子目录级 `mklink /J`**；游戏退出后再扫描原目录相对启动前基线新增的非系统厂商目录，自动迁入 `Saves\` 归档（兼顾极端硬编码 `%USERPROFILE%\AppData\Roaming\<Vendor>` 的老游戏）。

4. **瞬间强关防丢档实测**：
   - 通过桥接路径向 5 大存档目录各写入 `65,536` 字节测试档（经 `.tmp -> .dat` 原子覆盖），并向 `Saved Games` 联接目录写入 `1,048,576` 字节（1MB）确定性字节流后**零等待立即执行 `wsb stop`**（`787 ms` 强杀沙盒）。
   - 宿主机侧逐文件核验：5 个 `save01.dat`（SHA-256 均为 `651127B7CCFFBCE21F900582FF7C4D3E8D66544F84D904AF29503C7C456A3ABD`）与 1MB 文件（SHA-256 `042D84D3772B8CC9080A8F388C428C11D88F8566E5A38FDA322FC8EA33492CFC`）**100% 字节级完好无损**，证明容器挂载目录直通宿主机 NTFS 缓存，强关沙盒不丢档。

---

### S6：注册表基线过滤与跨沙盒增量恢复实测

1. **干净沙盒 `HKCU\Software` 初始默认顶层子键清单（共 8 项）**：
   ```json
   [
     "appdatalow",
     "ChangeTracker",
     "Classes",
     "Google",
     "Microsoft",
     "Policies",
     "RegisteredApplications",
     "Wow6432Node"
   ]
   ```
   *(注：`HKCU\Software\Microsoft` 下预置约 47 个系统子键，`guest-agent` 增量比对默认忽略上述 8 个系统顶层键；若启用 32 位老游戏支持，可对 `HKCU\Software\Wow6432Node` 内部同样按启动前子键基线做二级差集导出。)*

2. **Unicode（日文/中文）导出与全新沙盒恢复验证**：
   - 写入 `HKCU\Software\GalVaultSpikeVendor\TestGame`：
     - `TitleJP` (`REG_SZ`) = `"星炬テスト_セーブデータ"`
     - `SaveNoteCN` (`REG_SZ`) = `"达妮娅_测试存档路径"`
     - `ResolutionWidth` (`REG_DWORD`) = `1920` (`0x00000780`)
     - `UnlockMask` (`REG_BINARY`) = `DE AD BE EF 00 11 22 33 88 99 AA BB`
     - 子键 `Audio\BgmVolume` (`REG_DWORD`) = `85` (`0x00000055`)
   - 基线差集精准识别出新增顶层键 `GalVaultSpikeVendor`，通过 `reg.exe export` 导出 `780` 字节 `.reg` 文件（实测首字节为 `0xFF 0xFE` UTF-16LE BOM）。
   - 销毁旧沙盒后启动**全新沙盒实例**（确认 `ExistedBeforeImport = false`），执行 `reg.exe import C:\GalVault\Profile\Registry\game_hkcu.reg`（`ExitCode = 0`；注意 `reg.exe` 将 `"The operation completed successfully."` 输出在 `stderr`，判成功须依据 `ExitCode == 0`）。
   - 读回验证：`TitleJPMatch = true`、`SaveNoteCNMatch = true`、`ResolutionMatch = true`、`UnlockMaskMatch = true`、`BgmVolumeMatch = true`，**100% 零乱码原样恢复**。
