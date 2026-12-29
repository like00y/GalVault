# GalVault 系统架构设计

## 一、总体架构图

```mermaid
flowchart TD
    UI["宿主机桌面端 UI (Tauri 2: React + TypeScript)"] --> HostCore["宿主机 Rust 后端 (游戏库 / 存档管理 / 安全哨兵 / 电源监听)"]
    HostCore --> DB["SQLite (游戏索引 / 时长 / 快照 SHA-256 / 审计日志)"]
    HostCore --> Provider["SandboxProvider 抽象接口"]

    Provider --> Wsb["WsbProvider (v1.0 主力: Win11 wsb.exe --raw + vGPU)"]
    Provider -.-> FutureHV["HyperVGpuPvProvider (未来扩展)"]
    Provider -.-> FutureSbie["SandboxieProvider (未来扩展)"]

    Wsb -->|"start / share / exec(System & ExistingLogin) / connect / stop"| Sandbox["Windows Sandbox 隔离实例 (默认断网 / 禁剪贴板)"]

    subgraph Guest["沙盒内部运行态"]
        Agent["guest-agent.exe（Rust 原生单文件，无黑框）"]
        Env["1~2秒装配: DX9 / VC++ / LAV / 日语字体 / LE / RTP"]
        Bridge["按目录桥接与增量归档 + 互斥串行 HKCU\Software 增量同步"]
        Game["目标独立游戏 / Galgame"]
        Agent --> Env
        Agent --> Bridge
        Env --> Game
        Bridge --> Game
    end

    Sandbox --- Guest

    Vault["宿主机 Vault 仓库 (建议位于 D 盘)"]
    Vault -->|"只读挂载 -> C:\GalVault\RuntimePack"| RuntimePack["RuntimePack (共享只读运行库 + guest-agent.exe)"]
    Vault -->|"只读挂载 -> C:\GalVault\Spec"| SpecDir["Specs/<GameID> (只读 launch_spec.json)"]
    Vault -->|"单游戏独立挂载 -> C:\GalVault\Game"| GameDir["Games/<GameID>"]
    Vault -->|"单游戏读写挂载 -> C:\GalVault\Profile"| ProfileDir["Profiles/<GameID> (Saves / Registry / Screenshots 中转 / 会话回执)"]
    Vault -->|"宿主机独占 (严禁挂载进沙盒)"| SnapshotsDir["Snapshots/<GameID> (ZIP 快照仓 + SHA-256 锁定)"]
    Vault -->|"宿主机集中归档"| CoverDir["Covers (当前 Vault 的本地封面)"]
    Vault -->|"宿主机独占"| ScreenshotDir["Screenshots/<GameID> (安全归档后的截图)"]
    ProfileDir -->|"宿主机校验后归档截图"| ScreenshotDir
    CoverDir -->|"动态 asset 协议"| UI
    ScreenshotDir -->|"动态 asset 协议"| UI

    RuntimePack -.-> Sandbox
    SpecDir -.-> Sandbox
    GameDir -.-> Sandbox
    ProfileDir -.-> Sandbox
```

---

## 二、代码仓分层结构

- **`core/`（`galvault-core`）**：
  - 宿主机与沙盒小管家共享的数据模型（`GameProfile`、`SandboxPolicy`、`RuntimeModules`、`LaunchSpec`、`AgentStatusReceipt`、`FlushAck`）；
  - 统一的路径安全规范化、越界检查、重解析点（`FILE_ATTRIBUTE_REPARSE_POINT`）逐级拦截、双向路径重叠判定与限量文件读取（`read_file_limited` / `read_string_limited`）；
  - 异常文件哨兵高危扩展名清单与合法注册表存档路径（`Registry/game_hkcu.reg`）精确放行规则；
  - `core::pe` 统一识别 x86/x64 PE 位数，供运行库装配和沙盒启动选择同位数组件；
  - `core/src/engine_detect.rs` 在宿主机限深、限量读取静态特征，离线推荐运行库、转区、内存和启动参数。专用游戏引擎优先于 Electron。识别结果新增的 `recommendedLaunchArgs` 缺省为空，沿用单游戏策略的 `launchArgs` 保存。导入和抽屉只在玩家点击后合并参数，保留手动显卡与网络设置。联网时只跳过本次新增的危险推荐参数，已有参数仍生效。编辑界面和原生启动预检均会提醒联网风险。
  - `SandboxProvider` 核心 Trait 定义、`MappedFolderSpec` 多挂载点宿主机/沙盒双向无重叠校验与单次解析结果直出 `.wsb` XML（生产构建彻底关闭测试隔离路径豁免）；契约单测独立外移至 `core/src/tests.rs`。
- **`apps/host-app/`**：
  - `src/` 包含 React + TypeScript + Tailwind 前端。`api/tauriClient.ts` 通过 `nativeClient.ts` 调用 43 条原生 Tauri IPC。仅开发服务器中的普通浏览器按需导入 `previewMock.ts`，生产包不含预览数据。`components/drawer/` 和 `components/import/` 负责展示，父组件与 `App.tsx` 管理请求代次、暂存状态和操作互斥。
  - `src-tauri/`：Tauri 2 Rust 宿主机核心（调用 `wsb.exe`、维护 SQLite 与快照 SHA-256、宿主机独占快照仓管理与旧快照逐项预检迁移、监控存档仓可疑文件、监听系统电源/休眠广播、控制窗口与托盘）。核心大模块采用 `foo.rs` 门面 + `foo/` 无环子目录结构：
    - `runtime_pack.rs` + `runtime_pack/`（`manifest.rs`、`verify_download.rs`、`archive_dotnet.rs`、`sandbox_install.rs`、`tests.rs`）；
    - `isolated_importer.rs` + `isolated_importer/`（`source_args.rs`、`staging.rs`、`finalize.rs`、`patch.rs`、`password.rs`、`guest_agent.rs`）；
    - `snapshot_manager.rs` + `snapshot_manager/`（`migration_create.rs`、`restore_swap.rs`、`transfer.rs`、`tests.rs`，同句柄校验与目录切换逆序补偿整体收敛在 `restore_swap.rs`）；
    - `service.rs` + `service/`（沿用分文件 `impl GalVaultService` 范式，拆出 `dto.rs`、`library.rs`、`snapshots_security.rs`、`runtime_imports.rs`；`service_v11_host_features.rs` 保持原位；核心服务构造、会话监督、结算与电源/退出协调保留在 `service.rs` 原位内聚）。
- **`apps/guest-agent/`（`galvault-guest-agent`）**：
  - 独立编译为 Windows GUI 子系统（`#![windows_subsystem = "windows"]`）的静态链接 CRT 单文件 `.exe`，全程零控制台黑框；测试外移至 `apps/guest-agent/src/tests.rs`；
  - 职责拆分：
    1. **环境装配器**：依据只读 `C:\GalVault\Spec\launch_spec.json` 执行免安装运行库挂载/链接、`AddFontResourceW` 字体加载、`regsvr32 /s` 解码器注册、RTP `.reg` 导入；
    2. **持久化桥接器**　自 v1.2.8 起采用 AppData 源头净化。沙盒的 Roaming / Local 保留原生路径，取消全局 Shell 文件夹重定向，不建立整目录联接，不覆写游戏子进程的 `APPDATA` / `LOCALAPPDATA`。在任务栏设置完成后采集基线，按厂商子目录联接旧档、回填顶层散档并增量归档新增数据。LocalLow、Documents、Saved Games 仍整目录联接到当前游戏的 `Saves`。
    3. **注册表增量守护**：以 Windows 命名互斥量串行化注册表扫描/导出/替换，临时文件使用 PID+随机 nonce 唯一名；仅在历史 `game_hkcu.reg` 导入完成后置位 `history_imported: true`（未导入完成前严禁删除或覆写历史注册表）；`agent_status.json` 由主代理独占写入，双路刷盘确认写入独立会话确认文件 `flush_ack.json`（携带 `session_nonce` 与 `token`），避免覆写终态回执或旧会话基线抢跑；
    4. **游戏拉起器**：支持直启或通过 Locale Emulator 注入拉起游戏，监听游戏主进程树生命周期。

---

## 三、宿主机 Vault 仓库物理布局（默认 `D:\GalVaultData`，与源码仓严格分离）

```text
D:\GalVaultData\
├── galvault.db                   # SQLite 游戏库索引、时长、快照 SHA-256、视图偏好与安全审计记录
├── RuntimePack\                  # 【纯绿色静态零件包，严禁污染宿主机系统，只读挂载至 C:\GalVault\RuntimePack】
│   ├── galvault-guest-agent.exe  # 内置自动同步更新的原生小管家
│   ├── dx9_vcredist\             # 纯净提取的 VC++ / DX9 运行库 DLL
│   ├── dotnet_xna\               # 微软 .NET 8.0.11 Desktop Runtime（x86 / x64，保留旧目录名）
│   ├── lav_filters\              # LAV DirectShow 解码滤镜，x86 / x64 分开归档
│   ├── openal_soft\              # OpenAL Soft，x86 / x64 的 OpenAL32.dll 分开归档
│   ├── fonts\                    # Noto Sans CJK JP（思源黑体日文） (AddFontResourceW 动态加载)
│   ├── locale_emulator\          # Locale Emulator 免重启日区转区组件
│   ├── 7zip\                     # 官方 7-Zip CLI (供断网沙盒内隔离拆解压缩包)
│   ├── openjdk\                  # (按需可选) Adoptium OpenJDK 绿色运行库
│   └── rpgmaker_rtp\             # XP / VX / VX Ace RTP（按需从日本官方 CDN 下载或离线导入）
├── Games\
│   └── <GameID>\                 # 「移入保险库托管」模式下的游戏本体（若选「原地引用」则记录外部绝对路径）
├── Specs\
│   └── <GameID>\                 # 【宿主机生成，强制只读挂载至 C:\GalVault\Spec，防沙盒内篡改指令】
│       └── launch_spec.json      # 本次会话启动指令清单（携带 session_nonce）
├── Snapshots\
│   └── <GameID>\                 # 【宿主机独占快照仓，绝不挂载进沙盒；逐项迁移旧 Profiles\<GameID>\Snapshots\】
│       └── <SnapshotID>.zip      # 自动快照滚动保留最近 10 份、手动快照永久保留；SQLite 落库 sha256，回滚时同句柄验哈希
├── Covers\
│   └── <GameID>_<内容哈希前16位>.<扩展名>  # 宿主机校验后归档的封面，SQLite 保存归档路径
├── Screenshots\
│   └── <GameID>\                 # 宿主机独占截图相册
└── Profiles\
    └── <GameID>\                 # 【单游戏读写挂载至 C:\GalVault\Profile】
        ├── Saves\                # 每次退出后由安全哨兵扫描可疑可执行文件/脚本与重解析点
        │   ├── AppData_Roaming\
        │   ├── AppData_Local\
        │   ├── AppData_LocalLow\
        │   ├── Documents\
        │   └── SavedGames\
        ├── Registry\
        │   ├── game_hkcu.reg     # HKCU\Software 增量注册表存档（唯一合法放行的 .reg 文件）
        │   └── baseline_keys.json # 本次会话注册表基线（含 session_nonce 与 history_imported 标记）
        ├── Screenshots\         # 沙盒内 Pictures\Screenshots 的中转目录
        ├── agent_status.json     # 主代理独占写入的会话状态回执（宿主机限量 256 KiB 读取并强验 session_nonce）
        ├── flush_now.signal      # 宿主机电源/休眠事件写入的紧急刷盘信号（含 token）
        └── flush_ack.json        # 双路刷盘独立确认回执（含 session_nonce 与 token，绝不混写 agent_status.json）
```

- 自定义封面经宿主机检查文件类型、重解析点、文件头和 16 MiB 大小上限后复制到 `<Vault>\Covers\`。打开旧库时迁移可读取的旧封面。
- 沙盒通过 `Pictures\Screenshots` 联接写入该游戏的中转目录。退出归档或安全扫描同步时，宿主机逐个校验重解析点、PNG/JPEG/WebP 后缀、文件头和 16 MiB 单图上限，再将合规图片移至 `<Vault>\Screenshots\<GameID>\`。
- 生产环境启用 CSP，Tauri 内置 `assetProtocol.scope` 为空。动态 `asset` 处理器仅放行当前 Vault 的 `Covers\` 与 `Screenshots\<GameID>\` 直接子文件，读取时复核路径与图片并返回 `Cache-Control: no-store`。截图前端还会核对当前游戏 ID 与回执文件名。

---

## 四、基于 `wsb.exe` 的完整启动与防丢档时序

1. **启动前安全预检与旧快照迁移**：
   - 在 `canonicalize` 之前逐级校验 Vault 固定根、单游戏托管目录及 `Specs`/`Profiles`/`Snapshots` 子目录不含任何重解析点（`FILE_ATTRIBUTE_REPARSE_POINT`）；
   - 若为外部引用模式，在入库与启动入口均执行与 Vault 根目录及其他已登记游戏目录的双向防重叠校验；
   - 旧快照迁往宿主机独占的 `<Vault>\Snapshots\<GameID>\`。迁移逐项预检、复制到临时文件并无覆盖提交。已登记快照若异常则阻断启动，未登记的异常条目留在原处告警。同名内容冲突时停止，不回滚已完成的其他条目。列表查询只有在取得同游戏独占许可时才迁移，忙碌时仅读已登记记录。
2. **生成只读启动清单与 4 项最小挂载**：
   - 宿主机检查当前在线 GPU（包括集成核显与可热插拔的外接独显），清理上轮状态/信号/确认文件，向 `<Vault>\Specs\<GameID>\launch_spec.json` 写入带 `session_nonce` 的启动清单；
   - 经 `SandboxStartConfig::validate` 校验 4 项挂载（宿主机侧与沙盒侧均互不重叠）并直接复用同一解析结果生成内联 `.wsb` XML：
     - `RuntimePack` → `C:\GalVault\RuntimePack`（强制只读）
     - `Specs/<GameID>` → `C:\GalVault\Spec`（强制只读）
     - `Games/<GameID>`（或已验外部目录） → `C:\GalVault\Game`（按配置只读或读写）
     - `Profiles/<GameID>` → `C:\GalVault\Profile`（独占读写）
   - 设置内存配额时，配置校验通过后写入 `<MemoryInMB>`（2048～65536 MiB）。留空沿用 Windows Sandbox 默认配置。
   - v1.2.1 的配置生成器默认写入 `<ProtectedClient>Enable</ProtectedClient>`。宿主机调用 `wsb start --config <xml> --raw` 启动实例并解析 `sandbox_id`。新建游戏默认断网并禁用剪贴板、麦克风和摄像头。
3. **系统级预装配与交互会话拉起**：
   - 通过 `wsb exec --id <id> -r System` 调用 `guest-agent.exe --phase system-setup --spec C:\GalVault\Spec\launch_spec.json`（静默完成系统级 DLL/解码器/字体/RTP 准备）；
   - LAV 滤镜按 PE 位数选择沙盒内同位数的 `regsvr32.exe`。OpenAL 的 x86/x64 DLL 分别装配至沙盒 `SysWOW64` 和 `System32`，启动时仅将与游戏 PE 位数匹配的 OpenAL 目录前置到 `PATH`。
   - 通过 `wsb connect --id <id>` 连接桌面会话，并通过 `wsb exec --id <id> -r ExistingLogin` 调用 `guest-agent.exe --phase launch-game --spec C:\GalVault\Spec\launch_spec.json`（建立用户目录联接、在互斥锁下采集基线并完成历史注册表导入后再置位 `history_imported`、启动游戏并开启注册表定时增量同步）。
4. **运行期电源广播防护**：
   - `WM_QUERYENDSESSION` 通过非阻塞通知异步预触发刷盘，`WndProc` 立即返回 `TRUE`；
   - `WM_ENDSESSION(TRUE)` 接入窗口和托盘共用的退出协调器，封堵新启动，由后台向活跃沙盒发出刷盘信号并执行回收和会话结算。`WndProc` 最多等待 3.5 秒，结算完成或宽限到期后返回 `0`。`WM_ENDSESSION(FALSE)` 直接返回 `0`；
   - `PBT_APMPOWERSTATUSCHANGE` 仅在 AC 切电池或带冷却去抖时轻写 `flush_now.signal`（不额外派生重型 `wsb exec`）；
   - `PBT_APMSUSPEND` 优先写入带令牌的 `flush_now.signal` 并在后台短时等待 `flush_ack.json`（限量 <= 256 KiB 读取并核验 `session_nonce` 与 `token`），超时绝不误记刷盘成功。
5. **退出回收、哨兵扫描与快照锁定**：
   - 游戏启动前若历史 AppData 厂商目录冲突或元数据不可读，立即报错。进程恢复后，运行回执写入失败由监控线程重试，监控异常也尽力保全注册表和存档。
   - 启动归属未知时，首次有效核对固定候选实例。普通回收只复核，强制回收通过可选 Tauri 请求头 `x-galvault-confirmed-ids` 传入用户勾选的 ID 数组，仅停止候选中仍存在且已确认的实例。关机和托盘重试均不代替用户确认。
   - 强停先在统一预算内发布刷盘信号，再通知界面。运行诊断按需记录 `archiveError` 和 `stopFlushUnconfirmed`，缺省字段兼容旧回执。
   - 宿主机对 `agent_status.json` 实行 256 KiB 限量读取并强验 `session_nonce`；
   - `AgentStatusReceipt` 可携带 `RunDiagnosticsSummary`，包括目标 PE 架构、主进程退出码、运行库装配明细、加载字体数、Locale Emulator 实际状态、捕获注册表键数、同步截图数和分阶段耗时（毫秒）。宿主机将有效回执中的摘要按游戏保存到 SQLite，详情抽屉读取最近一份记录；
   - 确认沙盒回收后，宿主机扫描整个档案仓的 34 项高危扩展名和可疑重解析点，并结算游玩时长。自动快照写入宿主机独占的 `<Vault>\Snapshots\<GameID>\`，受 `20_000` 条目上限与字节预算限制，哈希记入 SQLite。强停时若未确认完整刷盘，跳过本次自动快照和旧备份淘汰。

## 五、v1.1.0 本体存档、隔离补丁与保险库维护

- **本体存档双向快照**。本体目录可写时，退出归档和手动快照将声明的 `localSaveSubdirs` 写入 ZIP 的 `GameLocal/<rel>/`。回滚按当前声明映射恢复到游戏本体。双向均经过相对路径校验、重解析点检查和安全哨兵。只读目录由启动预检提示，创建快照时跳过本体存档，回滚含本体存档的快照前须恢复写入权限。
- **断网隔离打补丁**。`PatchGame` 占用沙盒生命周期的统一独占槽。补丁沙盒挂载只读 `RuntimePack`、只读启动清单、受控只读补丁源、读写目标游戏目录与独立暂存回执目录。玩家的 `Profiles/<GameID>` 物理上不挂载。确认回收后，宿主机静态重扫启动候选并更新安全告警。
- **外部存档导入与导出**。导入仅接收本机文件夹或标准 ZIP。宿主机经安全哨兵检查，拦截可执行文件、脚本和重解析点，创建手动保护快照后才切换目标槽位。标准槽位由枚举定位，游戏本体槽位要求从已声明的可写存档子目录选择。当前存档和历史快照均可导出为保险库外的本机 ZIP。
- **空间与目录维护**。设置页读取当前 Vault 的分区占用，清理孤立暂存须取得空闲独占槽。安全打开目录通过 `SafeHostDirectoryTarget` 白名单定位 Vault 根、运行库、指定游戏本体、快照仓或截图仓。宿主机核验现有目录及重解析点后才交给 `explorer.exe`。

## 六、文件与状态保护（v1.2.1 起，更新至 v1.2.9）

- **归档密码（v1.2.9）**仅在导入、接力或补丁的独立只读 `Spec` 映射内短暂保存。清单字段 `passwordFile` 只写固定文件名 `archive.pwd`，宿主机按当前用户 SID 创建受保护的单用户 DACL，客体在启动阶段读取并校验后交给原有 7-Zip 命令行。宿主机在执行返回或异常退出时尝试零覆写并删除，启动时按任务目录与清单复核残留。只读映射下客体删除失败由宿主机兜底。
- **隔离导入**分别记录复制清单 `copied_source_files` 和允许删除的清单 `deletable_source_files`。入库成功且用户选择清理后，宿主机只复核并尝试删除两份清单中与用户选定路径匹配的原件。其他分卷和安装器伴随文件只参与复制。
- **跨盘托管**独占新建目标根目录、子目录和文件。名称冲突即中止，禁止覆盖文件或合并目录。成功登记游戏后才清理原件。跨盘迁入后删源或卸载后清理暂存目录失败，通过可选 `cleanupWarning` 上报，不将已提交操作误报为失败。
- **历史注册表**由 `guest-agent` 在基线中记录允许追踪的游戏子键 `tracked_history_keys`。刷盘时与新增键合并去重，保留预置厂商根下的游戏进度，避免整棵导出厂商配置。
- **安全哨兵**在粉碎时通过文件句柄复核硬链接数。仅确认普通文件只有一个链接时才零覆写。多链接或无法确认时只尝试移除当前目录项。
- **运行库发布**先核验暂存文件和关键组件，生成回执后才切换目录。包括纯 ZIP 在内的安装任务都要取得组件写锁并独占沙盒槽，直到正式目录和来源复核通过或回滚结束。
- **老仓清理（v1.2.9）**按相对路径与文件名正向识别，仅在挂载前、退出结算和独立复扫时处理指定的 15 棵桌面子树。预检发现未知文件、硬链接或不安全路径时保留整棵子树并记录原因。外部存档导入和快照恢复只扫描并更新告警。
- **RTP 回收**限制单文件 512 MiB、合计 2 GiB。切换前与客体共用素材根目录探测，未命中官方哈希的本地产物还须通过目录、资源类型和 RGSS 文件名检查。
- **托管迁入**先排查源目录树内的重解析点，再尝试同卷重命名或跨卷复制。

## 七、多层归档与安装器隔离接力（v1.2.2 起，更新至 v1.2.9）

1. **入口与静态探测**。文件框允许选择改后缀的单文件。拖放或手输的未知路径先按目录扫描，确认非目录后提示用户尝试拆包。宿主机复核普通文件和重解析点，读取至多 512 字节探测 7z、ZIP、RAR 和带有效首块校验和的 USTAR，并在 `0x8001`、`0x8801`、`0x9001` 各试读 5 字节匹配 ISO 的 `CD001`。宿主机不展开归档、不运行安装程序。
2. **格式协议**。单卷改后缀、拼接归档或 TAR 通过 `LaunchAction::ExtractArchive` 的 `formatHint` 指定格式，限 `7z`、`zip`、`rar`、`iso`、`tar`。仅明确指定 7z、ZIP 或 RAR 的单卷可用非零 `payloadOffset` 或正数 `payloadLength`，省略时分别从文件开头起算、延伸至文件末尾。
   隔离导入在末尾 2 MiB 内查找 ZIP/ZIP64 结束记录，核验目录和本地头后以注释末尾为载荷终点。有尾随数据时，守护程序只在断网沙盒中复制到该终点，保留 ZIP 前缀以兼容绝对偏移。存档和快照仍要求 ZIP 注释精确抵达文件末尾。
   宿主暂存整组输入、客体创建临时载荷前分别检查目标卷可用空间，预留 64 MiB。解压仍直写映射目录。首层和接力解压都要求当次会话的启动阶段完成回执以及守护程序和解压进程双零退出码。
3. **候选与选择**。`stage_isolated_import` 首次暂存后返回第 0 层。内层扫描最多下探 4 层目录、检查 4096 个条目，按组统计分卷和安装器伴随文件。前端合并 `nestedArchiveCandidates`、`nestedInstallerCandidates`，缺省均为空。无主程序时引导接力，已有主程序时保留直接入库入口。每次只处理用户选中的一项，密码或安装参数只用于本层。
4. **切换与回退**。`continueIsolatedImport` 以 `{ req }` 调用 `continue_isolated_import`，传入暂存标识、相对路径、动作及本层参数。后端校验路径、类型和层数，预留暂存并在取得沙盒独占槽后复核。只读挂载所选文件及同组副本，输出另写入 `_staging_relay_<uuid>`。通过安全检查才切换暂存并递增 `relayDepth`，失败保留原层供重试。`maxRelayDepth` 默认为 5，到顶仍可入库或取消。接力时锁定表单和关闭入口。
5. **收尾与契约**。`sourceKind` 描述本层动作，`stagingId`、最外层源路径、建议标题和原件删除授权随暂存延续。确认入库沿用 `finalize_isolated_import`，放弃沿用 `cancel_isolated_import`。契约测试逐条比对 43 条命令的 Rust 声明、注册、原生调用和参数，并用前后端共用 JSON 样例核验请求与返回值。

## 八、v1.2.9 安全与稳定性基线

- **会话与刷盘**　来源不明的沙盒须按候选 ID 显式确认。并发回收成功后仍执行结算和哨兵复扫。强停的 1.5 秒刷盘预算包含信号发布等待，较旧的确认或迟到失败不会覆盖已确认的新状态。休眠和关机预告使用独立标志，避免普通事件队列拥堵时丢失。
- **持久化**　启动前阻断历史厂商目录冲突，恢复游戏进程后重试运行回执。历史注册表导入仅包含允许追踪的节。旧快照即使没有 SHA-256，导出前也须预检 ZIP。
- **界面与资源**　快捷粉碎及回滚需要二次确认。操作提交与列表刷新分别报告结果。删除截图前复核图片，截断的图片签名不能单独通过检查。生产 CSP 与受限密码文件见[安全模型](SECURITY_MODEL.md)。
- **交付**　运行时同步内置守护程序前比对内容摘要。构建时扫描本机路径并核对守护程序与内嵌副本的 SHA-256。安装根目录映射 `LICENSE`、`LICENSE_EXCEPTION.md` 和 `THIRD_PARTY_NOTICES.txt`，具体边界见[构建脚本](../scripts/README.md)。
