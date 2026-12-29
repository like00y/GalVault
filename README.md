<p align="center">
  <img src="apps/host-app/src/assets/brand-icon.png" width="96" height="96" alt="GalVault 白色 DVD 盒、银盘与安全盾">
</p>
<h1 align="center">GalVault</h1>
<p align="center"><strong>面向独立游戏与 Galgame 的 Windows 11 轻量级永久安全沙盒</strong></p>
<p align="center">
  <strong>v1.2.9</strong> · Windows x64 · <a href="LICENSE">GPL-3.0-only</a> · <a href="LICENSE_EXCEPTION.md">Windows 链接例外</a>
</p>

把游戏文件夹、压缩包或安装程序拖上书架。GalVault 在 Windows Sandbox 中拆包、安装和运行游戏，退出后回收沙盒。**每款游戏的存档、注册表进度和快照单独保存在本机**，下次从书架打开就能接着玩。

**运行要求**　Windows 11 专业版、企业版或教育版（x64），启用硬件虚拟化和 **Windows Sandbox**，系统须提供原生 `wsb.exe` CLI。桌面界面需要 Microsoft Edge WebView2 Runtime。

[安装与核验](#安装与核验) · [第一次使用](#第一次使用) · [版本变化](#版本变化) · [从源码构建](#从源码构建) · [安全模型](docs/SECURITY_MODEL.md)

## 实机截图

![Win98 SE 浅色主题，磨砂白塑胶 DVD 盒与银色光盘组成的 3D 书架](docs/screenshots/01-shelf-3d-light.jpg)

**浅色 3D 书架**　Win98 SE 风格的磨砂白塑胶 DVD 盒。聚焦游戏时，盒面转向正面，光盘从盒侧探出。

| 深色 3D 书架 | 网格书架墙 |
| :---: | :---: |
| ![Win98 SE 深色主题下的立体 DVD 盒架](docs/screenshots/02-shelf-3d-dark.jpg) | ![平铺海报墙中的游戏封面网格](docs/screenshots/05-shelf-grid-wall.jpg) |
| 切换深色主题，保留盒脊和光盘细节 | 平铺浏览封面，快速定位馆藏 |

| Electron 启动抽屉 | 永久快照与安全哨兵 |
| :---: | :---: |
| ![Electron 引擎识别、WebGL 启动参数与隔离策略](docs/screenshots/03-drawer-launch-electron.jpg) | ![单游戏快照时间轴与存档仓安全哨兵面板](docs/screenshots/04-drawer-snapshots-security.jpg) |
| 检查引擎建议，按需合并启动参数 | 创建手动快照，查看存档告警与回滚选项 |

## 安装与核验

从本项目的 **Releases** 选择同一版本的 x64 安装包（NSIS `.exe` 或 MSI `.msi`）和该文件的 SHA-256。两种安装包的摘要不同。在下载目录打开 PowerShell，按实际文件名运行对应的一行。

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath .\GalVault_1.2.9_x64-setup.exe
Get-FileHash -Algorithm SHA256 -LiteralPath .\GalVault_1.2.9_x64_zh-CN.msi
```

将 `Hash` 的全部 64 位十六进制字符与可信发布页上的值逐位比对。摘要不符、缺少校验值或无法确认来源时，请停止安装。摘要只能验证文件是否与发布者给出的副本一致。

项目未购买商业 EV 代码签名证书。新文件信誉不足时，[Microsoft Defender SmartScreen](https://learn.microsoft.com/zh-cn/windows/apps/package-and-deploy/smartscreen-reputation) 可能显示“Windows 已保护你的电脑”，未签名的安装包还可能显示“未知发布者”。请先核验来源和摘要，保留系统防护设置。也可自行从源码构建。

## 第一次使用

1. **选择保险库。** 将游戏与档案放在源码目录和系统用户目录之外。已解压的文件夹可移入保险库托管，也可原地引用。原地引用默认只读，开启写入后游戏可以修改原目录。
2. **拖入游戏。** 归档格式提示只允许 `7z`、`zip`、`rar`、`iso`、`tar`。拆包需要配件箱中的 7-Zip。遇到分卷、加密内包或安装器，可在断网沙盒内逐层选择，首次暂存后最多接力 5 层。默认保留原件。
3. **确认启动策略。** 新游戏默认断网并禁用剪贴板、麦克风和摄像头。单游戏联网设置会保存，直到手动关闭。安全灯只反映未解决告警与联网状态。运行库按游戏需要从[官方来源允许清单](runtime-pack/README.md)单独获取。
4. **保存进度。** 正常退出后，符合条件的自动快照滚动保留最近 10 份。手动快照可写备注并永久保留。发现可疑文件或强停刷盘未确认时，跳过本次自动快照和旧备份淘汰。

> **隔离边界**　沙盒销毁后，可写挂载中的改动仍会留在宿主机。历史快照由宿主机独占。哨兵检查可疑扩展名与重解析点，无法保证文件无害。回滚或粉碎前，请确认涉及的存档和本体目录。详见[安全模型](docs/SECURITY_MODEL.md)。

## 版本变化

| 版本 | 主要变化 |
| --- | --- |
| **v1.2.9** | 开源前完成本轮 14 项 P1 与 25 项 P2 加固，覆盖旧档保护、解压密码隔离、RTP 回收、会话回收、刷盘诊断、操作确认及构建校验。保留 43 条原生 Tauri IPC。自有代码切换至 GPL-3.0-only，附第 7 条链接例外。 |
| **v1.2.8** | 支持三明治双头尾混淆包与 TAR（USTAR）接力拆包，ZIP/ZIP64 在 2 MiB 尾窗内定位并按需截尾。AppData 从源头隔离系统杂物。新增 Electron 识别与 WebGL 参数建议，联网时仅跳过本次新增的危险参数，已有参数仍生效。v1.2.9 在原生启动预检中也会提示风险。 |
| **v1.2.7** | RPG Maker XP 1.03、VX 2.02、VX Ace 1.00 三代 RTP 支持日本官方 CDN 直链、SHA-256 核验和断网沙盒拆解，保留离线导入。 |
| **v1.2.6** | 更新立体 DVD 应用图标，细化 3D 书架的塑胶反光、镜面银盘和展示角度，重绘像素图标与滚动条。 |
| **v1.2.5** | 引入 Windows 98 SE 复古浅色和深色界面。游戏会话默认自动隐藏沙盒任务栏，可在全局设置中关闭。 |

更早版本的隔离补丁、截图相册、注册表增量同步、存档导入导出与引擎识别等功能见[研发路线图](docs/ROADMAP.md)。

## 从源码构建

准备 Rust Stable（`x86_64-pc-windows-msvc`）、Visual Studio C++ 生成工具、Windows SDK、Node.js 20+ 与 npm。首次安装依赖及准备打包工具可能需要联网。在仓库根目录运行以下命令。

```powershell
Push-Location apps\host-app
npm.cmd ci
npm.cmd run build:bundle
Pop-Location
```

默认输出位于 `target\release\bundle\nsis\` 和 `target\release\bundle\msi\`。若设置了 `CARGO_TARGET_DIR`，将 `target` 替换为该目录。打包前会编译静态 CRT 守护程序并校验资源摘要，再构建前端。正式构建的路径重映射、检查范围和图标生成方法见[构建脚本](scripts/README.md)。

开发时可在 `apps/host-app` 运行 `npm.cmd run dev` 预览模拟数据，或用 `npm.cmd run tauri dev` 连接原生后端。日常回归按[测试说明](tests/README.md)单独验证生产挂载限制，再运行工作区与前端测试。

## 公开文档

| 了解主题 | 文档 |
| --- | --- |
| 可用功能与安全边界 | [产品需求](docs/PRD.md) · [安全模型](docs/SECURITY_MODEL.md) · [安全策略](SECURITY.md) · [运行库配件箱](runtime-pack/README.md) |
| 实现与设计取舍 | [系统架构](docs/ARCHITECTURE.md) · [架构决策记录](docs/ADR/README.md) · [历史验证记录](docs/SPIKE_CHECKLIST.md) |
| 构建、测试与演进 | [桌面应用](apps/host-app/README.md) · [构建脚本](scripts/README.md) · [测试入口](tests/README.md) · [更新日志](CHANGELOG.md) · [研发路线图](docs/ROADMAP.md) · [贡献指南](CONTRIBUTING.md) |

## 许可与对应源码

GalVault 自有代码采用 [GNU GPL 第 3 版（GPL-3.0-only）](LICENSE)。[第 7 条链接例外](LICENSE_EXCEPTION.md)允许与指定的 Windows SDK、Microsoft Edge WebView2 SDK / Loader 和 MSVC 运行时系统库链接并分发所得桌面程序。微软及其他第三方组件仍适用各自条款。安装根目录随附这两份文件和[第三方声明](THIRD_PARTY_NOTICES.txt)。

**获取对应源码**　请在下载二进制安装包的同一 Release 中，按版本和文件名找到完整对应源码包或其免费下载链接。发布者应同时提供构建该安装包所用的确切源码（含修改）、所需依赖源码、锁文件、生成资源的输入以及编译与安装脚本。请按发布记录核对版本，开发分支的最新代码可能已经变化。

[RuntimePack 清单](runtime-pack/manifest.json)只提供官方来源允许清单、按需下载指引和校验信息，不授予第三方再分发权。源码与安装包均不捆绑清单所列的游戏运行库二进制或 RTP 素材。
