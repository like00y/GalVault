# GalVault 研发路线图与任务看板（ROADMAP）

> 每次完成子任务或调整阶段目标时同步更新本文件。

## 当前阶段

**v1.2.9 正式版已收口交付。** 已完成开源发布前全量安全加固、文档校准、实机截图归档与协议切换，保留 43 条原生 Tauri IPC。当前许可为 [GPL-3.0-only](../LICENSE)，附 [Windows SDK、WebView2 Loader 与 MSVC 系统库链接例外](../LICENSE_EXCEPTION.md)。下方各版本的测试与打包数据均对应各自里程碑。

上一版 v1.2.8 的主要变化为三明治混淆包和 TAR 接力、AppData 源头净化及 Electron WebGL 建议。联网时仅跳过本次新增的危险参数，已有参数仍生效。v1.2.9 将该风险同步到原生启动预检。

---

## 里程碑追踪

### Stage 0：建仓与底层真机探路（Spike）
- [x] 确立技术路线：Tauri 2（Rust + React/TS）+ Rust 原生 `guest-agent` + Win11 `wsb.exe`（可插拔 `SandboxProvider`）
- [x] 建立标准化工作区、Cargo Workspace 骨架与规范文档
- [x] 完成 `docs/SPIKE_CHECKLIST.md` 中的 S1～S6 全部真机验证
- [x] 根据 Spike 实测结果最终定稿 `core` 通信协议与目录桥接方案（记入 `docs/ADR/`）

### Stage 1：v0.1 最小可玩版（`v0.1-mvp`）
- [x] 搭建 `apps/host-app`（Tauri 2 + React + TypeScript + Tailwind + 3D 典藏盒波浪抽盒架 UI + 专属应用图标）
- [x] 实现 `core` 层 `SandboxProvider` Trait、`GameProfile`、安全路径校验与单元测试
- [x] 实现 `WsbProvider`（`wsb.exe --raw` 调度、GPU 在线检测、动态 `<vGPU>` 配置生成）
- [x] 实现 `guest-agent.exe` 核心功能（无黑框、存档实时桥接、注册表定时增量同步、游戏进程树守护）
- [x] 实现 SQLite 游戏库存储、双模式拖拽文件夹入库、一键启动与退出自动回收
- [x] 端到端真机验收：拖入无害模拟程序，验明物理断网、只读挂载保护、强关保档与游玩时长统计

### Stage 2：v0.5 精装游戏舱（`v0.5-cabin`）
- [x] 设计并实现 `runtime-pack/` 官方来源允许清单与校验系统（VC++/DX9 / .NET Desktop / LAV / 日语字体 / LE / OpenAL / 7-Zip / OpenJDK / 老版 RTP）
- [x] `guest-agent.exe` 实现毫秒级免安装环境装配（`AddFontResourceW` 字体动态加载、`regsvr32 /s` 滤镜注册、绿色 DLL 注入、`LEProc.exe` 日区转区与 RTP 映射）
- [x] 实现单游戏存档 + 注册表 ZIP 快照时光机（自动快照滚动保留最近 10 份、手动备注永久快照、防穿越一键回滚、零残留卸载）
- [x] 书架 UI 升级：零执行提取 `.exe` 原生高清图标与主题色、自定义封面、筛选与收藏

### Stage 3：v0.8 安全堡垒（`v0.8-fortress`）
- [x] 压缩包（`.zip`/`.7z`/`.rar`/分卷加密包）与安装包（`setup.exe`）强制断网沙盒内全隔离解压安装两阶段入库（宿主机零执行）
- [x] 存档仓异常可执行文件/脚本安全哨兵（退出自动防毒巡检拦截带毒快照、珊瑚红标告警、一键物理零覆写粉碎、一键回滚干净快照与安全审计中心）
- [x] 宿主机 `WM_POWERBROADCAST` 休眠/关机事件后台隐藏顶层窗口监听与双保险紧急增量刷盘防丢档保护

### Stage 4：v0.9 质感打磨与双架构兼容补齐（`v0.9-polish`）
- [x] 升级 `decorations: false` 一体化现代无边框窗口、开启 `protocol-asset` 本地封面渲染与窗口控制权限
- [x] 实现右下角系统托盘快捷菜单与活跃沙盒会话防误关自动收进系统托盘守护
- [x] 基于微软官方 `windows` crate 原生 Win32 COM `IFileOpenDialog` 实现零第三方依赖文件夹/归档包/封面图/运行库浏览选择框，全链路接入「浏览…」按钮与全局新入库默认显卡偏好
- [x] 书架顶栏新增标签胶囊一键点击筛选栏，联动实时搜索与仅看收藏
- [x] 补全 `vcRedistDx9`（x86/x64 VC++ + DirectX 9.0c 双架构核心 DLL）与 `dotNetXna`（x86/x64 `.NET Desktop Runtime` 含 WinForms/WPF）及 `galvault://runtime-download-progress` 实时流式下载进度条

### Stage 5：v1.0.0 正式发行版交付（`v1.0.0`）
- [x] 打通 Tauri 2 官方 `@tauri-apps/cli` 标准化构建打包管线（自动前置构建 `+crt-static` 零黑框 `galvault-guest-agent.exe` 并随 `bundle.resources` 内置封装）
- [x] 产出带多 DPI 高清图标、简体中文安装向导、桌面/开始菜单快捷方式及正规卸载程序的正式安装包（`GalVault_1.0.0_x64-setup.exe` 与 `GalVault_1.0.0_x64_zh-CN.msi`）
- [x] 通过全工作区单元测试与三大阶段真机 `wsb.exe` 串行端到端回归总检，零残留归档发布

### Stage 6：v1.0.1 稳定性与兼容性修复（`v1.0.1`）
- [x] 完成四个修复窗口的实现。涵盖宿主机独占快照仓与电源刷盘、会话与退出收敛、沙盒持久化与双架构运行库、前端会话同步和交互防误触。
- [x] 新导入默认勾选 `vcRedistDx9`、`lavFilters`、`notoCjkJpFonts`、`openAlSoft`，可在入库弹窗逐项取消。已安装的运行库按策略装配，未安装的组件按原流程跳过。
- [x] 支持 LAV x86/x64 分包注册、OpenAL 双位数系统目录装配与按游戏位数选择 `PATH`，配件箱可识别并补齐旧版单架构 LAV。
- [x] 落地集中封面归档、生产 CSP 与 `.msi` 隔离导入。运行库任务在切页后保留，切库后按当前 Vault 重载。

### Stage 7：v1.1.0 实用体验与安全维护升级（`v1.1.0`）
- [x] **窗口一（底座契约与沙盒增强）**：向后兼容扩展启动参数、沙盒内存配额 `<MemoryInMB>`、辅助 `.exe` 临时启动、本体内存档子目录声明与进度/备注字段；新增本地离线引擎静态特征识别、`Pictures\Screenshots` 截图联接与 `guest-agent` 结构化运行诊断回执
- [x] **窗口二（宿主机安全业务能力）**：落地断网沙盒隔离打补丁（不挂玩家存档仓）、本体内存档子目录双向快照与外部存档安全导入/导出（强制哨兵预检 + 导入前保护快照）、启动前轻量预检、截图独占仓安全归档与保险库空间透视/安全打开目录
- [x] **窗口三 · 前端与文档**。书架支持进度筛选与多维排序，导入弹窗提供引擎徽章与推荐配置。抽屉支持启动预检与启动增强、隔离打补丁、ZIP 导出与外部存档导入、截图相册、进度和备忘、诊断复制及安全打开目录。设置页提供空间占用明细与孤立暂存清理。
- [x] **窗口三 · 发布验收（已打 `v1.1.0` 标签）**。已完成全工作区回归（Rust 348 passed + 前端 85 passed）、独立临时 Vault 单实例串行真机总检（零残留）与两轮 `gpt-6.2-astra xhigh` 只读 Diff 复审收敛；已统一升版 `1.1.0` 并构建核验 `GalVault_1.1.0_x64-setup.exe` 与 `GalVault_1.1.0_x64_zh-CN.msi` 正式安装包。

### Stage 8：v1.1.1 安全边界与体验精修（`v1.1.1`，已打 `v1.1.1` 标签）
- [x] **核心与守护端（5 项）**：统一 `AppData` 归档与恢复目录过滤以支持合法点号目录（如 `.renpy`）跨沙盒联接读档并排除系统属性目录；普通安装器 `RunInstaller` 复用 `CREATE_SUSPENDED` + `JobObject` 防逃逸；VC++/DX9 回退 `PATH` 按目标 PE 架构精准匹配；修正吉里吉里被 `Config.tjs + scenario` 误判为 TyranoScript；安装归拢保留空子目录（如 `SaveData`）。
- [x] **宿主机安全与生命周期（4 项）**：旧快照迁移仅迁 DB 已登记或通过预检的合法 `.zip`（已登记异常阻断启动、未登记非法条目留原地告警）；主动强停刷盘超时跳过不完整自动快照与旧备份淘汰；`WM_QUERYENDSESSION` 异步触发刷盘立即返回 `TRUE`、`WM_ENDSESSION(TRUE)` 接入退出协调器并在宽限内有界等待结算（同步更新 `docs/ARCHITECTURE.md`）；安全哨兵与一键粉碎全范围覆盖单游戏 `Profiles/<GameID>` 根层及全部普通子目录。
- [x] **前端交互与文档发版（5 项）**：策略编辑同步合并 `securityStatus` 并用 `directSecurityVersion` 防双向状态竞态；入库提交期以 `<fieldset disabled>` 锁定最终配置表单；快照回滚确认框补明 `localSaveSubdirs` 覆盖及拍照时不存在目录的移除后果；`list_snapshots` 读取错误独立展示与重试；对齐 `README.md`、全量版本升至 `1.1.1`，经两轮 `gpt-6.2-astra xhigh` 只读 Diff 复审收敛、独立临时 Vault 串行真机冒烟（含点号 `AppData` 二局读档专项）与正式 NSIS/MSI 安装包构建核验。

### Stage 9：v1.2.0 图标与 UI 全面焕新（`v1.2.0`，已打 `v1.2.0` 标签）
- [x] **白瓷光盘盒应用图标**由零外部依赖的 `scripts/build-app-icons.ps1` 统一生成多尺寸 PNG、ICO 和侧栏资源。
- [x] **首次安装默认跟随系统外观**，保留旧配置的显式浅色或深色选择。
- [x] **窗口壳**统一使用全局冷雪白·晴空蓝和净暗夜实心色板。侧栏可在 196px 与 68px 间切换，单行顶栏支持折叠筛选、激活计数和一键重置。
- [x] **3D 书架**支持竖版六面 DVD 盒、Cover Flow 翻页、Disc Peek 探盘、运行态缓转与三态封套。操作按钮集中在悬浮底台。
- [x] **右侧悬浮抽屉**整合「启动与隔离」「存档与安全」「档案与截图」三个页签，配件箱、审计中心、设置页与弹窗统一样式。
- [x] **回归单测**覆盖侧栏、筛选、页签、主题、3D 书架与封套。Rust、前端与 Tauri 统一升版至 `1.2.0`，同步 README。
- [x] **发布验收**：完成全工作区回归（Rust 362 passed + 前端 120 passed）、两轮 `gpt-6.3-astra xhigh` 只读 Diff 复审收敛（修复 3D 侧盒原地双击直启 P1）、正式 `GalVault_1.2.0_x64-setup.exe` 与 `GalVault_1.2.0_x64_zh-CN.msi` 安装包构建核验及生产界面全场景目视验收，零残留合入 `main` 并打 `v1.2.0` 正式标签。

### v1.2.0 工程加固：中观模块化重构（纯行为等价，保持 `1.2.0` 不升版）
- [x] **第一段（基线护栏、测试外移与前端剥离）**：修复 3 个旧 E2E 真机测试初始化隔离顺序（`0P`），补齐 42 条原生 IPC 参数断言与跨语言 JSON 契约单测，外移 `core` / `guest-agent` 内联测试，将 `tauriClient.ts` 拆分为门面 + `nativeClient.ts` + `previewMock.ts`，并抽离 `GameDetailDrawer`（5 个展示子面板）与 `ImportGameModal`（3 个展示表单）。
- [x] **第二段（宿主机后端分域模块化拆分与 4B 阈值封手）**：完成批 3A/3B（`runtime_pack/` 5 子模块）、批 3C（`isolated_importer/` 4 子模块，保留普通 `0/3010` 与补丁 `1641` 退出码差异）、批 3D（`snapshot_manager/` 4 子模块，同句柄校验与目录切换逆序补偿整体收敛在 `restore_swap.rs`）与批 4A（`service/` 4 个分文件 `impl GalVaultService` 外围子模块 + 合并 `sanitize_tags` 与 `guest-agent` 定位两处重复工具），按 4B 停手阈值将核心构造、会话监督、结算与电源/退出协调留在 `service.rs` 原位内聚；同步完成静态 `galvault-guest-agent.exe` 重编自检、全量 544 项回归基线（Rust 371 + 前端 173 + `production_mount_guard` 2/2）与 4 套独立临时 Vault 单实例串行真机 `wsb.exe` 冒烟（零残留）。

### Stage 10：v1.2.1 实战安全加固、缺陷闭环与开源发布合规（历史版本采用 MIT）
- [x] **一期 20 项高价值安全加固**：启用 `<ProtectedClient>Enable</ProtectedClient>`、哨兵扩展至 34 项并加硬链接零覆写保护、GUID 规范化与快照合并预算/安全删除、彻底分离隔离导入复制与删除清单、跨盘托管独占防覆盖、历史 `game_hkcu.reg` 子键精准追踪、运行库先验后切回滚与最小 13 项 Tauri 权限收紧；经两轮只读终审与双真机冒烟验收。
- [x] **二期路线一 22 项实用修复**：完善 `AppData` 冲突与安装基线区分、LE 转区精确结算、多位分卷归组、快照提交前预检与旧库无覆盖迁入、紧急刷盘分级确认、纯 ZIP 发布锁、纯词法客体路径、`wsb` 输出限流、基线预算、清单统一验签、拆包退出码传播、电源错误透出与图片切库代次防串库。
- [x] **二期路线二隐私脱敏、开源合规与正式升版**：测试与文档隐私脱敏、该版本新增 MIT `LICENSE` 与 `THIRD_PARTY_NOTICES.txt` 并随安装包分发、`.gitignore` 治理并纳入根 `Cargo.lock`；Release 去除 `CARGO_MANIFEST_DIR` 回溯，新增 `scripts/lib/build-sanitization.ps1` 与 `scripts/build-bundle.ps1` 实现双端 `--remap-path-prefix` 与四目录零泄露自检；全仓及两份锁文件同步升版至 `1.2.1`。
- [x] **终审、真机冒烟与正式交付**：完成两轮只读终审 13 项收口（含三条刷盘/电源信号路径共用单调递增序号）；离线基线达到 **Rust 482 + `production_mount_guard` 2/2 + 前端 180（含 42 个 IPC 契约）** 全绿；单实例串行真机 `e2e_stage2_cabin_smoke`（`19.06s`）与 `e2e_stage3_fortress_smoke`（`79.99s`）全通且零残留；正式产出 `GalVault_1.2.1_x64-setup.exe` 与 `GalVault_1.2.1_x64_zh-CN.msi`（Host/Guest 双端本机路径扫描 0 命中）并完成本机静默覆装 SHA-256 核验。

### Stage 11：v1.2.2 多层加密套娃压缩包与内层安装器隔离接力（已合入 `main`）
- [x] **切片 1～3**：完成受控 4 值 `format_hint` 白名单协议（`ADR-0003`）、纯静态限量魔数探测（7z/ZIP/RAR/ISO 含防和谐改后缀）、暂存区限深嵌套候选扫描（分卷聚合 + 安装器）、`continue_isolated_import` 隔离接力引擎（5 层上限、失败保留现场、原子切换、最外层删源不漂移）、前端三态接力交互与 43 条原生 IPC 契约测试，并仅将工作区包与前端根包升版至 `1.2.2`。
- [x] **两轮只读终审、三套真机冒烟与零泄露正式交付**：完成 2 轮只读终审收口（受保护 `_relay_backup_*` 防孤立清理误删与自动恢复、转正强制复核磁盘元数据防缓存失效、`guest-agent` 区分 RAR4 `-trar` 与 RAR5 `-trar5`、接力安装强制要求非空有效载荷、纯套娃态保留可选手动入库入口）；离线基线达到 **Rust 506 + `production_mount_guard` 2/2 + 前端 190（含 43 条 IPC 契约）** 全绿；单实例串行真机 `e2e_stage2_cabin_smoke`（`15.66s`）、`stage3_fortress_full_stack_real_wsb_e2e_smoke`（`75.38s`）与 `v122_nested_encrypted_relay_real_wsb_smoke`（`32.65s`）全通且零残留；正式产出 `GalVault_1.2.2_x64-setup.exe`（`4.79 MB`）与 `GalVault_1.2.2_x64_zh-CN.msi`（`6.85 MB`），Host/Guest 双端四目录本机路径扫描双双 0 命中，并完成本机静默覆装 SHA-256 核验。

### Stage 12：v1.2.3 图种/视频种拼接包自动识别与手动兜底接力（已合入 `main`）
- [x] **切片 1～2**：完成协议 `payload_offset` 向后兼容扩展、前 8 MiB 流式拼接包强校验（7z StartHeader IEEE CRC32、RAR4/RAR5、尾部 ZIP/ZIP64）、客体端偏移处 RAR5 区分与 `> 1 MiB` 7z/RAR `%TEMP%` 流式剥壳（ZIP 严禁截断前缀并按需扩展 `-tzip:s{Size}`）、零 `.exe` 暂存区手动选文件兜底接力（按体积降序前 64 项）、前端拼接伪装徽标与兜底卡片、预览模拟与 43 条原生 IPC 契约回归，并仅将工作区自有包与前端根包升版至 `1.2.3`。
- [x] **两轮只读终审、三套真机冒烟与零泄露正式交付**：完成 2 轮 `gpt-6.3-astra max` 只读终审全部 7 项 P1 + 5 项 P2 + `finalize.rs` 元数据边界收口（含双向 Store 嵌套外层判定与绝对偏移 ZIP/ZIP64 目录逆序扫描、超 8 MiB ZIP `-tzip:s`、ZIP64 定位、RAR4 `MHD_COMMENT` CRC、RAR5 首块结构、4 级子目录扫描深度统一及跨阶段文件快照一致性复核）；离线基线达到 **Rust 544 + `production_mount_guard` 2/2 + 前端 198/198（含 43 条 IPC 契约）** 全绿；单实例串行真机 `e2e_stage2_cabin_smoke`（`17.25s`）、`stage3_fortress_full_stack_real_wsb_e2e_smoke`（`85.33s`）与 `v123_polyglot_video_encrypted_relay_real_wsb_smoke`（`50.44s`）全通且前后 `wsb list --raw` 均为 `{"WindowsSandboxEnvironments":[]}` 零残留；正式产出 `GalVault_1.2.3_x64-setup.exe`（`4.80 MB`）与 `GalVault_1.2.3_x64_zh-CN.msi`（`6.86 MB`），Host/Guest 双端四目录本机路径扫描双双 0 命中，并完成本机静默覆装 SHA-256 100% 核验。

### Stage 13：v1.2.4 运行库实机问题修复与拆包超时加固（已合入 `main`）
- [x] **单切片实现**：对齐 Locale Emulator 2.5.0.1 真实必选文件（移除不存在的 `LECommonLibrary.dll`，保留官方 SHA-256 与旧目录兼容）；保留微软原厂静默拆包流，新增 `SandboxProvider::exec_with_timeout` 与断网拆包 900 秒硬超时及 `extracting` 阶段柔和动效与等待提示；改造「一键配齐」为单项失败容错续跑与顶部汇总回报；隐藏 WebView2 解压密码框原生小眼睛并同步升版至 `1.2.4`（仅更新工作区自有包与前端根包）。
- [x] **两轮只读终审收敛、三套真机冒烟与零泄露正式交付**：完成 2 轮 `gpt-6.3-astra max` 只读终审全部 4 项 P1（按写入序号合并并发回读与单组件卸载回读、批次最终状态复核与四态按钮、三通道通知隔离、超时强杀 5 秒有限轮询回收）与 4 项极简 P2（LE 根目录三文件严格校验、导入锁定路径输入与 RTP 文案、两条独立限定 CSS 规则保留补丁弹窗原生按钮、`wsb exec` 拒绝非对象 JSON）收敛放行；离线基线达到 **Rust 551 + `production_mount_guard` 2/2 + 5 份 `.ps1` AST + 前端 210/210（含 43 条 IPC 契约）** 全绿；单实例串行真机 `e2e_stage2_cabin_smoke`（`19.78s`）、`stage3_fortress_full_stack_real_wsb_e2e_smoke`（`73.57s`）与 `v123_polyglot_video_encrypted_relay_real_wsb_smoke`（`33.31s`）全通且前后 `wsb list --raw` 均为 `{"WindowsSandboxEnvironments":[]}` 零残留；正式产出 `GalVault_1.2.4_x64-setup.exe`（`4.80 MB`）与 `GalVault_1.2.4_x64_zh-CN.msi`（`6.85 MB`），Host/Guest 双端四目录本机路径扫描双双 0 命中，并完成本机 `%LOCALAPPDATA%\GalVault` 静默覆装 SHA-256 100% 与合规文件核验。

### Stage 14：v1.2.5 沙盒任务栏自动隐藏与原版 Windows 98 SE 复古界面重塑（已合入 `main`）
- [x] **切片 1～3**：新增协议 `LaunchSpec.auto_hide_taskbar` 与宿主机 `AppSettings.auto_hide_sandbox_taskbar`（默认 `true`，仅 `RunGame` 透传），沙盒客体端落地 `SHAppBarMessage` + `StuckRects3` 第 8 字节 `0x01` 位核验/回退双保险（严格非致命且早于注册表基线采集）；全面重塑 100% 原版 Windows 98 SE 浅色配色/凹凸骨骼及协调护眼深色模式、零依赖 38 枚复古像素 SVG 图标集、经典资源管理器目录树与蓝天白云四色彩虹线 WebView 书架左栏、磨砂白塑胶竖版 3D DVD 盒 + 3D 书架隔板 + 光学银盘精雕，并将运行库控制面板清单化、安全审计/全局设置（含任务栏自动隐藏开关）/详单抽屉与全部弹窗收口为 Win98 属性页风格，完整保留 43 条原生 IPC 契约、白瓷光盘盒应用图标与 `archivePassword` 双小眼睛隐藏规则，仅将工作区自有包与前端根包升版至 `1.2.5`。
- [x] **两轮只读终审、四套真机冒烟与零泄露正式交付**：完成 2 轮 `gpt-6.3-astra max` 只读终审全项收口（含定点 PID 重启 `explorer.exe` 防竞态、测试环境隔离守卫、急速切游就绪态取消、补丁提交即隐藏密码与 34 项哨兵扩展名对齐）；离线基线达到 **Rust 560 + `production_mount_guard` 2/2 + 5 份 `.ps1` AST + 前端 217/217（含 43 条 IPC 契约）** 全绿；单实例串行真机 `v125_taskbar_auto_hide_real_wsb_smoke`（`11.62s`，验明 `StuckRects3\Settings[8] & 0x01 == 0x01` 且零 `game_hkcu.reg` 系统键污染）、`e2e_stage2_cabin_smoke`（`19.75s`）、`stage3_fortress_full_stack_real_wsb_e2e_smoke`（`75.31s`）与 `v123_polyglot_video_encrypted_relay_real_wsb_smoke`（`29.31s`）四套全通且前后 `wsb list --raw` 均为 `{"WindowsSandboxEnvironments":[]}` 零残留；正式产出 `GalVault_1.2.5_x64-setup.exe`（`4.79 MB`）与 `GalVault_1.2.5_x64_zh-CN.msi`（`6.85 MB`），Host/Guest 双端四目录本机路径扫描双双 0 命中，并完成本机 `%LOCALAPPDATA%\GalVault` 静默覆装 SHA-256 100% 与合规文件核验。

### Stage 15：v1.2.6 Windows 98 复古应用主图标重塑、3D 塑胶 DVD 与镜面碟片精雕及全界面细节收口（已合入 `main`）
- [x] **切片 1～2**：扩展零外部依赖 `scripts/build-app-icons.ps1 -Win98BuiltIn`，重绘透明底 Windows 98 复古立体应用主图标（微侧白塑胶 DVD 盒 + 光滑镜面银盘 + 翠绿安全盾，含 16/24/32 独立像素稿与 7 帧 ICO）；精雕 3D 磨砂白塑胶盒微侧静止展示角（`2deg` / `16deg`）、23 单位注塑厚度、合页折脊与随指针流动的透明 PP 塑料覆膜反光、立体倒角书架隔板，并彻底去除 `.gv-disc` 黑胶式同心细纹，重绘 100% 光滑镜面液银双扇面蝴蝶结高光与透明夹环；同步收口分组框实心遮断白线、正宗 16px Win98 凹凸滚动条与四向箭头按钮、点阵压凹粗体选中态、界面组件停止使用 `lucide-react`并替换火苗为回收站与补齐原生 32×32 精绘大图标、10 处 Win98 凸起黑三角下拉框、去除侧栏重复待命条、「查找(S)」文案与标题栏四键 18×16 对齐，仅将工作区自有包与前端根包升版至 `1.2.6`。
- [x] **两轮只读终审、双真机回归冒烟与零泄露正式交付**：完成 2 轮 `gpt-6.3-astra max` 只读终审收敛放行（修复平铺视图运行绿环露出与 `overflow: clip` 防溢边、选中按钮禁用灰态优先级、图标脚本 `StringFormat` 显式释放及文档图标说明同步）；离线基线达到 **Rust 560 + `production_mount_guard` 2/2 + 5 份 `.ps1` AST + `icon.ico` 7 帧透明底核验 + 前端 218/218（含 43 条 IPC 契约）** 全绿；单实例串行真机 `v125_taskbar_auto_hide_real_wsb_smoke`（`11.93s`）与 `e2e_stage2_cabin_smoke`（`18.92s`）全通且前后 `wsb list --raw` 均为 `{"WindowsSandboxEnvironments":[]}` 零残留；正式产出 `GalVault_1.2.6_x64-setup.exe`（`4.75 MB`）与 `GalVault_1.2.6_x64_zh-CN.msi`（`6.80 MB`），Host/Guest 双端四目录本机路径扫描双双 0 命中，并完成本机 `%LOCALAPPDATA%\GalVault` 静默覆装 SHA-256 100% 与合规文件核验。

### Stage 16：v1.2.7 老版 RPG Maker RTP 日本官网直链下载与断网沙盒拆解（已合入 `main`）
- [x] **阶段 0 体检与切片 1～2**：只读体检锁定日本官网三代 RTP 真包精确 SHA-256、Inno Setup 安装框架与 CP932 编码；新增 `RuntimeModuleId::is_rpg_maker_rtp()` 与 `DownloadSourceFamily::RpgMakerOfficial`（严格锁定 `https://cdn.tkool.jp/updata/rtp/<单段安全文件名>.zip` 与同源重定向，放行 `rpgmakerofficial.com` 官方指引页）；堵住离线导入命中官方哈希绕过沙盒路径并保留本地替代包 `UnverifiedLocal` 兜底；沙盒脚本补齐 CP932 防 Zip-Slip 解压、Inno Setup 静默安装与注册表产物收集并维持 RTP `.exe` 彻底清理；前端同步双获取按钮、许可提示与沙盒占锁（保持 `ESSENTIAL_MODULES` 核心 6 项与全部 43 条原生 IPC 契约不变），仅将工作区自有包与前端根包升版至 `1.2.7`。
- [x] **真机三包端到端实测、只读终审与零泄露交付**：新增 `e2e_v127_rtp_real_wsb_smoke` 单实例串行实测三代官方 CDN 直链下载 + 断网沙盒拆解 + `verify_module` + 真实 `galvault-guest-agent.exe` 三代注册表映射全部一次通过（`405.03s`，零 `.exe`/脚本/卸载残留），同步补跑 `e2e_stage2_cabin_smoke`（`29.08s`）通过且 `wsb list --raw` 返回 `{"WindowsSandboxEnvironments":[]}`；1 轮 `gpt-6.3-astra max` 只读终审直接放行（`P0 × 0`、`P1 × 0`）；离线全检达到 **Rust 564 + `production_mount_guard` 2/2 + 前端 222/222** 全绿；正式产出 `GalVault_1.2.7_x64-setup.exe`（`4.75 MB`）与 `GalVault_1.2.7_x64_zh-CN.msi`（`6.82 MB`），Host/Guest 双端四目录本机路径扫描 0 命中，并完成本机静默覆装 SHA-256 100% 核验。

### Stage 17：v1.2.8 三明治伪装包与 `.tar` 拆包、`%APPDATA%` 源头净化及 Electron WebGL 护栏（已合入 `main`）
- [x] **切片 1**：隔离导入 `embedded_zip` 尾窗扩至 `2 MiB`（`MAX_CANDIDATES = 256`）穿透混淆拖尾并完整闭环校验中央目录与 LFH；协议新增向后兼容 `payload_length` 与 `"tar"` 格式白名单（5 项）；沙盒客体端对带尾随混淆的 ZIP 按 `[0..payload_end]` 流式截尾保留前缀并通过 `-tzip:s` / `-ttar` 安全拆包；`zip_guard.rs` 与 `sentinel.rs` 严防 Polyglot 红线零修改。
- [x] **切片 2**：移除 `AppData` / `Local AppData` 的 HKCU 全局重定向与子进程环境变量覆写，前置 `enable_sandbox_taskbar_auto_hide` 至桥接基线前根除截断/0 字节壁纸黑屏与 `Pictures.library-ms` 误报，补齐顶层散档回填/归档与 ~5 秒首轮增量同步；宿主机落地老仓只读子树验毒自动净化（不新增 UI 按钮、34 项哨兵规则一字不改）。
- [x] **切片 3**：新增 `GameEngineKind::Electron` 离线静态识别（严排 NW.js 且低于专用引擎优先级）与 `EngineDetectionResult.recommended_launch_args`（推荐 `8192 MB` 与 5 项 WebGL 参数）；导入向导与详情抽屉支持一键合并/补全（绝不自动开 vGPU、联网时仅跳过本次新增的危险参数，已有参数仍生效。联网含 `--no-sandbox` / `--disable-gpu-sandbox` 时实时展示风险提示，v1.2.9 另加原生启动预检提醒，保持全部 43 条原生 IPC 契约不变）。
- [x] **切片 4、2 轮只读终审、五套真机冒烟与零泄露交付**：完成 2 轮 `gpt-6.3-astra max` 只读终审 6 项问题全部收口（宿主机清理严格收窄至 15 棵确定 Windows 桌面杂物子树并全量普通文件预检硬链接计数、历史散档冲突启动前报错防丢档、中央目录完整核验防提前接受、根目录 NW.js 抑制子目录 Electron 兜底、真机冒烟补齐 20 秒内首轮 5 秒运行期增量归档与合法 `Packages` 留存实证）；离线全检达到 **Rust 595 + `production_mount_guard` 2/2 + 前端 231/231（含 43 条 IPC 契约）** 全绿；五套单实例串行真机冒烟全通（新增 `v128_sandwich_zip64_tar_encrypted_relay_real_wsb_smoke` `39.82s` 与 `v128_appdata_purification_and_legacy_heal_real_wsb_smoke` `25.19s`，回归 `e2e_stage2_cabin_smoke` `25.34s`、`v125_taskbar_auto_hide_real_wsb_smoke` `10.36s`、`v123_polyglot_video_encrypted_relay_real_wsb_smoke` `63.70s`，前后 `wsb list --raw` 均为 `{"WindowsSandboxEnvironments":[]}`）；仅将工作区自有包与前端根包升版至 `1.2.8`，正式产出 `GalVault_1.2.8_x64-setup.exe`（`4.77 MB`）与 `GalVault_1.2.8_x64_zh-CN.msi`（`6.83 MB`），Host/Guest 双端四目录本机路径扫描 0 命中并完成本机静默覆装 SHA-256 100% 核验。

### Stage 18 · v1.2.9 开源收口与 GPL-3.0-only 许可切换

- [x] **存档与外部输入**　旧仓按文件正向识别，外部导入和恢复只扫描。收紧 RTP 回收、复制空间预算、解压完成回执与托管路径校验。
- [x] **会话与持久化**　阻断历史目录冲突，重试运行回执，按确认 ID 回收沙盒。加强并发结算、限时刷盘、电源通知、注册表导入和快照预检，按主程序位置复核引擎。
- [x] **交互与构建**　解压密码改用受限临时文件。增加破坏性操作确认、清理警告与联网风险提示，复核图片和守护程序摘要，隔离预览代码，移除未使用的图标依赖。以上合计 14 项 P1、25 项 P2。
- [x] **许可与文档**　自有代码由 MIT 切换为 GPL-3.0-only，另附第 7 条链接例外。同步安装资源映射、第三方署名、官方来源允许清单、核心文档、五张实机截图及版本字段。历史 MIT 发布记录保留。
- [x] **真机冒烟、终审与正式打包验收**：补齐无锁目录备份与恢复重命名的瞬时占锁有限退避重试；离线全检达到 **Rust 632 + `production_mount_guard` 2/2 + 5 份 `.ps1` AST + 前端 256/256（含 43/43 原生 IPC 契约）** 全绿；六套单实例串行真机 `wsb.exe` 冒烟全通（`v128_sandwich_zip64_tar_encrypted_relay_real_wsb_smoke` `43.79s`、`v128_appdata_purification_and_legacy_heal_real_wsb_smoke` `30.50s`、`stage2_cabin_runtime_and_snapshot_real_wsb_e2e_smoke` `26.78s`、`v125_taskbar_auto_hide_real_wsb_smoke` `10.96s`、`v123_polyglot_video_encrypted_relay_real_wsb_smoke` `34.10s`、`stage3_fortress_full_stack_real_wsb_e2e_smoke` `88.41s`，每项前后 `wsb list --raw` 均为 `{"WindowsSandboxEnvironments":[]}`）；第 1 轮只读终审一次性通过（`P0 = 0, P1 = 0`）；正式产出 `GalVault_1.2.9_x64-setup.exe`（`4.82 MB`）与 `GalVault_1.2.9_x64_zh-CN.msi`（`6.91 MB`），Host/Guest 四目录路径扫描零命中并完成本机静默覆装 SHA-256 与许可文件落位 100% 核验。

### 后续演进展望（v1.2+ 储备）
- [ ] 在独立公开仓中按版本发布 GitHub Release，附安装包、SHA-256 及完整对应源码获取方式（可选 GitHub Actions 离线 CI）
- [ ] 基于 `SandboxProvider` 抽象按需评估接入 `Hyper-V GPU-PV` 或 `Sandboxie-Plus` 第二隔离引擎（面向多沙盒并发与 USB 手柄直通场景）
