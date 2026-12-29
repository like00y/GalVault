# Windows 构建脚本

在仓库根目录使用 PowerShell。构建环境和首次安装依赖见[项目说明](../README.md)。脚本使用仓内锁文件和 `apps/host-app/node_modules` 中的 Tauri CLI。

| 脚本 | 入口与职责 |
| --- | --- |
| [build-bundle.ps1](build-bundle.ps1) | `apps/host-app` 下的 `npm.cmd run build:bundle` 调用此脚本。设置路径映射，运行 Tauri 生产构建，默认生成 NSIS / MSI，随后检查 Host、Guest 及内嵌 Guest 副本。 |
| [prebuild-bundle.ps1](prebuild-bundle.ps1) | `tauri.conf.json` 的 `beforeBuildCommand`。调用守护程序构建脚本，复制到 `apps/host-app/src-tauri/resources/` 并核对 SHA-256，再执行 `npm.cmd run build` 完成类型检查与 Vite 生产构建。 |
| [build-guest-agent.ps1](build-guest-agent.ps1) | 使用 `cargo build --locked` 单独编译 x64 MSVC Release 守护程序，启用 `+crt-static`，检查 PE GUI 子系统、动态 CRT 引用和本机路径。可选 `-CopyToDir` 会覆盖目标目录的同名文件并校验摘要。 |
| [build-app-icons.ps1](build-app-icons.ps1) | `-Win98BuiltIn` 使用内置立体 DVD 图标，`-Source` 接受方形 JPG / PNG。重新生成并检查 Tauri PNG、ICO 多尺寸图标和前端 `brand-icon.png`，会覆盖已有图标。 |
| [lib/build-sanitization.ps1](lib/build-sanitization.ps1) | 供前三项脚本加载的公共函数库。解析相对路径，检查打包参数，临时设置并恢复环境，构建 `--remap-path-prefix` 规则，处理日志、路径扫描和资源摘要比对。 |

## 常用入口

```powershell
# 单独编译守护程序，用于准备真机测试
.\scripts\build-guest-agent.ps1

# 生成正式安装包，自动触发预构建
Push-Location apps\host-app
npm.cmd run build:bundle
Pop-Location
```

默认宿主程序在 `target\release\`，守护程序在 `target\x86_64-pc-windows-msvc\release\`。宿主机沿用 Tauri 默认 CRT 配置。相对 `CARGO_HOME` 与 `CARGO_TARGET_DIR` 均以调用脚本时的目录为基准。自定义目标目录会替代 `target` 并参与扫描。正式打包入口拒绝 `CARGO_BUILD_TARGET` 和改变目标、输出目录或配置的透传参数。

## 验收边界

- [Tauri 配置](../apps/host-app/src-tauri/tauri.conf.json)将 `LICENSE`、`LICENSE_EXCEPTION.md`、`THIRD_PARTY_NOTICES.txt` 映射到安装根目录，守护程序放在 `resources/` 下。资源映射由[宿主机契约测试](../apps/host-app/src-tauri/tests/window_tray_dialog_tests.rs)检查。
- 自动扫描覆盖上述可执行文件与内嵌前的资源副本。独立 PDB、最终 NSIS / MSI 内部文件及安装后的落盘内容需另行核验。SHA-256 比对检查文件一致性，无法代替发布者签名验证。
- [构建辅助函数测试](../tests/build_sanitization_tests.ps1)可离线单独执行，无需生成安装包。
