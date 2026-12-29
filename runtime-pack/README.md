# 纯绿色只读运行库配件箱清单（`runtime-pack`）

[`manifest.json`](manifest.json) 是 GalVault 运行库配件箱的**官方来源允许清单与按需下载指引**。宿主机编译时通过 `include_str!` 内嵌配方，运行时按条目核对来源、哈希或签名及发布者。清单不授予第三方再分发权，源码与安装包均不捆绑所列运行库二进制文件或 RTP 素材。

老版 RPG Maker XP、VX 和 VX Ace 的 RTP 不在「一键配齐常用环境」中。请根据游戏所需版本和相应许可，按需单独从日本官方 CDN 下载或离线导入。官方直链包须命中固定 SHA-256，命中官方哈希的离线包同样经断网沙盒拆解。其他允许导入的本地替代包标记为 `UnverifiedLocal`，回收时仅接受符合目录、素材类型与 RGSS 文件名规则的产物。RTP 回收上限为单文件 512 MiB、累计 2 GiB。

---

## 一、核心安全与宿主机零污染红线

1. **仓库零二进制提交**：严禁将任何第三方运行库安装包、`.dll`、`.ax`、字体文件或闭源 RTP 素材直接提交至 Git 仓库。
2. **宿主机零安装、零污染**：
   - 严禁在宿主机直接执行任何下载或用户本地导入的 `.exe` / `.msi` 安装包；
   - 严禁向宿主机 `C:\Windows\System32`、`SysWOW64`、系统字体目录或宿主机注册表写入任何内容；
   - 所有组件均以纯静态文件形式收纳于 `<Vault>\RuntimePack\<subdir>`，启动游戏时以**强制只读模式**（`<ReadOnly>true</ReadOnly>`）映射至沙盒内 `C:\GalVault\RuntimePack`。
3. **官方域名硬门禁**：
   - 自动下载仅允许 `HTTPS` 协议且严格限制于 [产品需求](../docs/PRD.md)第四节所列官方来源允许清单的主机与路径：
     - 微软官方：`microsoft.com`、`www.microsoft.com`、`download.microsoft.com`、`builds.dotnet.microsoft.com`、`download.visualstudio.microsoft.com` 及受控前缀 `aka.ms/vs/`；
     - GitHub 官方权威仓库 Releases：`Nevcairiel/LAVFilters`、`xupefei/Locale-Emulator`、`notofonts/noto-cjk`、`kcat/openal-soft`、`ip7z/7zip`、`adoptium/temurin21-binaries`；
     - RPG Maker 日本官方 CDN：严格锁定 `https://cdn.tkool.jp/updata/rtp/<单段安全文件名>.zip`（不含查询参数或片段，官方指引页锁定 `rpgmakerofficial.com` / `tkool.jp` / `rpgmakerweb.com`，重定向同样严禁越出该来源族与目录前缀）；
   - 任何 `http://` 明文链接、第三方网盘、个人分叉仓库或路径穿越 URL 均被硬门禁直接拦截。
4. **按配方校验来源与安装内容**：
   - 下载落入临时暂存文件后，立即流式核验 `expectedSha256`（若配置固定哈希）及 Win32 `WinVerifyTrust` Authenticode 数字签名（若要求签名）；任一必需校验失败时中止并尝试清理临时文件。
   - 入库完成后在模块目录生成 `.galvault_receipt.json`，记录全部已安装文件的大小与小写 SHA-256 指纹，供 `verify_module` 随时检测离线篡改或文件缺失（一旦不符立即标记 `corrupted`）。

---

## 二、官方来源允许清单中的 11 项运行库组件

| 组件 ID (`moduleId`) | 目标子目录 (`subdir`) | 包格式 | 获取方式与校验策略 | 核心标志文件 (`keySentinelFiles`) |
| :--- | :--- | :--- | :--- | :--- |
| `vcRedistDx9` | `dx9_vcredist` | `sandboxInstaller` | 微软 `aka.ms` 和 `download.microsoft.com` 官方直链 + 强制微软 Authenticode 签名 + 断网沙盒拆解 | `vcruntime140.dll`, `msvcp140.dll` |
| `dotNetXna` | `dotnet_xna` | `zip` | `.NET 8.0.11 Desktop Runtime` x86 / x64 免安装归档 + 防穿越解压 + `dotnet.exe` 签名校验 | `dotnet.exe`、`hostfxr.dll` |
| `lavFilters` | `lav_filters` | `zip` | `Nevcairiel/LAVFilters` 官方 x86/x64 ZIP 分目录安全解压，另核 `avcodec-lav-61.dll` | 各架构的 `LAVVideo.ax`、`LAVAudio.ax`、`LAVSplitter.ax` |
| `localeEmulator` | `locale_emulator` | `zip` | `xupefei/Locale-Emulator` 官方 Release ZIP + 精确 SHA-256 核验 | `LEProc.exe`、`LoaderDll.dll`、`LocaleEmulator.dll` |
| `notoCjkJpFonts` | `fonts` | `zip` | `notofonts/noto-cjk` 官方 ZIP，提取 Noto Sans CJK JP（思源黑体日文） | `NotoSansCJKjp-Regular.otf` |
| `openAlSoft` | `openal_soft` | `zip` | `kcat/openal-soft` 官方 ZIP 校验 SHA-256 并按 PE 位数提取 | `x86/OpenAL32.dll`、`x64/OpenAL32.dll` |
| `sevenZipCli` | `7zip` | `sandboxInstaller` | `ip7z/7zip` 官方 Release 的 `7z2606-x64.exe`，核验 SHA-256 后在断网沙盒中拆解 | `7z.exe` |
| `adoptiumOpenJdk` | `openjdk` | `zip` | `adoptium/temurin21-binaries` 官方 JRE ZIP + 防穿越安全解压 | `bin/java.exe`、`bin/javaw.exe` |
| `rpgMakerXpRtp` | `rpgmaker_rtp\xp` | `sandboxInstaller` | 日本官方 CDN 直链（`cdn.tkool.jp/updata/rtp/xp_rtp103.zip`）+ 精确 SHA-256 核验 + 断网沙盒 Inno Setup 拆解（保留离线导入兜底） | `001-Blue01.png` |
| `rpgMakerVxRtp` | `rpgmaker_rtp\vx` | `sandboxInstaller` | 日本官方 CDN 直链（`cdn.tkool.jp/updata/rtp/vx_rtp202.zip`）+ 精确 SHA-256 核验 + 断网沙盒 Inno Setup 拆解（保留离线导入兜底） | `Window.png` |
| `rpgMakerVxAceRtp` | `rpgmaker_rtp\vxace` | `sandboxInstaller` | 日本官方 CDN 直链（`cdn.tkool.jp/updata/rtp/vxace_rtp100.zip`）+ 精确 SHA-256 核验 + 断网沙盒 Inno Setup 拆解（保留离线导入兜底） | `Window.png` |
