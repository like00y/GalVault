# GalVault 宿主机桌面应用

桌面端使用 Tauri 2。React、TypeScript 和 Tailwind CSS 负责界面，Rust 后端负责游戏库、沙盒会话、快照和托盘。

- `src/components/` 包含书架、详情抽屉、入库向导和设置界面。
- `src/api/tauriClient.ts` 统一调用入口。桌面端通过 `nativeClient.ts` 调用原生命令，浏览器预览使用 `previewMock.ts` 的模拟数据。
- `src-tauri/src/` 和 `src-tauri/tests/` 分别存放宿主机后端和集成测试。`src-tauri/tauri.conf.json` 定义窗口、安全策略和安装包资源。

## 开发与构建

在本目录使用 PowerShell。首次准备前端依赖时运行 `npm.cmd ci`。桌面端还需要 Rust MSVC 工具链、Visual Studio C++ 生成工具和 WebView2。

| 命令 | 用途 |
| --- | --- |
| `npm.cmd run dev` | 启动 Vite 浏览器预览，使用模拟数据 |
| `npm.cmd run tauri dev` | 启动 Tauri 桌面应用，调用实际后端 |
| `npm.cmd run typecheck` | 检查 TypeScript 类型 |
| `npm.cmd test` | 运行 Node.js 单元测试 |
| `npm.cmd run build` | 检查类型并将前端生产资源写入 `dist/` |
| `npm.cmd run build:bundle` | 通过预构建脚本编译守护程序与前端，再生成 NSIS 和 MSI 安装包 |

在仓库根目录运行 `cargo test -p galvault-core --test production_mount_guard`，单独验证默认特性下的生产挂载限制。再运行 `cargo test --workspace` 检查整个工作区。这两项检查均无需预先打包。

桌面端实际启动游戏需要 Windows Sandbox。开发环境和安装包输出位置见[项目说明](../../README.md)。
