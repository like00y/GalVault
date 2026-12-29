# ADR-0001：初始技术栈与核心隔离引擎选型

- **日期**：2026-11-27
- **状态**：已采纳

## 背景

GalVault 面向个人独立游戏与 Galgame，提供桌面书架、硬件级隔离、存档与注册表持久化以及按需运行库装配。应用需控制磁盘占用，并适配 Windows 11 下集成核显与外接独显（eGPU）共存、外接设备热插拔等场景。

## 决策

1. **宿主机客户端**采用 Tauri 2（Rust + React / TypeScript / Tailwind）。沙盒内的 `guest-agent.exe` 是 Rust 原生单文件程序。两端通过 Cargo 工作区共享 `galvault-core`。
2. **v1.0 核心隔离引擎**：采用 Windows 11 新版官方 **`wsb.exe` CLI（`--raw` JSON 模式）+ 动态 `<vGPU>` 策略**。
3. **扩展性架构**：将隔离引擎抽象为 `SandboxProvider` Trait，与上层游戏库、存档仓和配件箱彻底解耦。

## 理由与影响

- **标准工具链**使用 Rust 稳定版（MSVC 目标）、Visual Studio C++ 生成工具、Windows SDK、Node.js 与 npm。桌面界面使用 WebView2，隔离运行依赖 Windows Sandbox 及其 `wsb.exe` 命令行工具。
- **双显卡适配**在启动时检测在线显卡，避免绑定固定设备路径。拔下外接独显后，可用集成核显启动新会话。若驱动兼容性不佳，可为单个游戏选择纯软件渲染。
- **未来可平滑演进**：若后续需要重度 3D、USB 手柄直通或兼容 Windows 家庭版，仅需实现新的 `SandboxProvider`（如 Hyper-V GPU-PV 或 Sandboxie-Plus），无需重写上层产品。
