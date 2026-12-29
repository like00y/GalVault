# 测试入口

## 日常离线回归

在 Windows 仓库根目录执行。先准备好 Rust 与 npm 依赖。按顺序完成 Rust 检查再构建前端，避免 Tauri 编译读取 `dist/` 时 Vite 正在重建该目录。

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p galvault-core --test production_mount_guard
cargo test --workspace
Push-Location apps\host-app
npm.cmd run typecheck
npm.cmd test
npm.cmd run build
Pop-Location
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\build_sanitization_tests.ps1
```

**生产挂载守卫须单独执行。** 宿主机开发依赖启用 `test-isolation-paths`。Cargo 工作区测试合并特性后，生产禁用断言会提前返回。独立运行 [production_mount_guard](../core/tests/production_mount_guard.rs) 才能检验默认特性下的用户目录挂载限制。

| 位置 | 覆盖范围 |
| --- | --- |
| [core/src/tests.rs](../core/src/tests.rs) 与 [core/tests/](../core/tests/) | 共享模型、协议、路径与挂载校验，独立的引擎识别、历史契约和生产挂载守卫。模块内也包含单测。 |
| [apps/guest-agent/src/tests.rs](../apps/guest-agent/src/tests.rs) 与 [v11_04_tests.rs](../apps/guest-agent/src/v11_04_tests.rs) | 客体路径、启动、运行库、注册表和诊断。桥接、载荷等模块内另有单测。 |
| [apps/host-app/src-tauri/src/](../apps/host-app/src-tauri/src/) 与 [tests/](../apps/host-app/src-tauri/tests/) | 后端模块测试与集成测试，涵盖模拟沙盒、隔离导入、配件箱、哨兵、电源、快照、图片、窗口和安装资源映射。 |
| [apps/host-app/tests/](../apps/host-app/tests/) | `node --test` 运行交互、状态、导入与生产构建测试。[IPC 测试](../apps/host-app/tests/ipcCoverageContracts.test.mjs)逐条核对 43 条命令的 Rust 声明、注册表、前端调用及参数。 |
| [contracts/](contracts/) 与 [fixtures/](fixtures/) | 前后端共享 JSON 样例和自研测试程序源码。夹具用于真机冒烟。 |
| [build_sanitization_tests.ps1](build_sanitization_tests.ps1) | 独立 PowerShell 检查，验证相对路径、重映射、日志脱敏、二进制扫描、资源哈希与脚本语法。Cargo 和 npm 不会代为执行。 |

## 独立真机冒烟清单

下列 6 个集成测试目标共有 **10 个 `#[ignore]` 用例**。默认工作区回归跳过它们。真机验收需 Windows Sandbox 和当前构建的静态守护程序，使用隔离测试仓，独占沙盒并逐个目标串行运行。部分用例需要宿主机联网获取官方组件。

| `galvault-host` 测试目标 | 用例数 | 范围 |
| --- | ---: | --- |
| [e2e_wsb_smoke](../apps/host-app/src-tauri/tests/e2e_wsb_smoke.rs) | 1 | 两局隔离运行、跨局持久化与回收 |
| [e2e_stage2_cabin_smoke](../apps/host-app/src-tauri/tests/e2e_stage2_cabin_smoke.rs) | 1 | 运行库装配与快照 |
| [e2e_stage3_fortress_smoke](../apps/host-app/src-tauri/tests/e2e_stage3_fortress_smoke.rs) | 4 | 完整导入流程、多层加密接力、视频拼接包接力、任务栏自动隐藏 |
| [e2e_v11_batch2_smoke](../apps/host-app/src-tauri/tests/e2e_v11_batch2_smoke.rs) | 1 | 隔离补丁与截图 |
| [e2e_v127_rtp_real_wsb_smoke](../apps/host-app/src-tauri/tests/e2e_v127_rtp_real_wsb_smoke.rs) | 1 | 三代 RTP 官方下载、拆解与注册表映射 |
| [e2e_v128_real_wsb_smoke](../apps/host-app/src-tauri/tests/e2e_v128_real_wsb_smoke.rs) | 2 | ZIP64 / TAR 三明治加密接力，AppData 源头净化与老仓处理 |

单目标真机验收的命令格式为 `cargo test -p galvault-host --test <目标名> -- --ignored --test-threads=1`。该模式会操作真实沙盒，应与上方离线回归分开。
