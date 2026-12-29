# 贡献指南（CONTRIBUTING）

感谢你关注并愿意参与 GalVault 的共建。本项目坚持**极简稳健、零冗余依赖、安全红线优先、每一步可验证**的工程原则。

---

## 一、开发环境要求

- **操作系统**：Windows 11 专业版 / 企业版 / 教育版（x64）；如需运行真机端到端测试，须开启系统功能 **Windows Sandbox** 并具备原生 `wsb.exe` CLI。
- **Rust 工具链**：Rust Stable（`x86_64-pc-windows-msvc`），附 `rustfmt` 与 `clippy`，以及 Visual Studio C++ 生成工具与 Windows SDK。
- **前端工具链**：Node.js 20+（推荐 22 LTS）与 npm。

---

## 二、核心安全与架构红线

提交任何代码前，请确认你的改动严格遵守以下底线：

1. **宿主机零执行**：宿主机端严禁直接运行游戏目录、压缩包、安装程序或存档仓内的任何可执行文件或脚本；解压与安装必须在断网隔离沙盒内完成。
2. **默认最小权限隔离**：新建游戏配置默认断网、禁用剪贴板共享、禁用麦克风/摄像头/打印机映射，且始终开启 `<ProtectedClient>Enable</ProtectedClient>`。
3. **一游一仓物理隔离**：启动单个游戏时仅允许挂载全局只读 `RuntimePack`、只读 `Spec`、当前游戏本体目录与当前游戏独占 `Profiles/<GameID>`，严禁挂载宿主机用户目录或整个保险库根目录。
4. **严格路径校验**：凡涉及宿主机路径、沙盒路径、解压/恢复目标路径的拼接与访问，必须经过 `core` 层统一规范化与防路径穿越/重解析点校验。
5. **引擎解耦**：所有对 `wsb.exe` 的调用须封装在 `SandboxProvider` Trait 后方，不在 UI 或业务逻辑层直接拼接外部命令。
6. **极简依赖与官方来源**：严禁引入冷门或缺乏验证的第三方包；严禁将游戏本体、版权素材或第三方运行库二进制提交进仓库。
7. **IPC 契约兼容**：保持现有原生 Tauri IPC 命令名与顶层参数键向后兼容；新增 DTO 响应字段须使用 `#[serde(default, skip_serializing_if = "Option::is_none")]` 并同步更新契约测试。

---

## 三、分支与提交规范

- 从 `main` 创建语义化分支：`feat/<主题>`、`fix/<问题>`、`security/<加固>`、`docs/<文档>`、`chore/<工程>`。
- 提交信息遵循 [Conventional Commits](https://www.conventionalcommits.org/)（推荐使用简洁中文正文），例如：
  - `fix(agent): 修复无锁目录备份遇瞬时占锁重试逻辑`
  - `security(host): 加强快照导出前完整性预检`
  - `docs(readme): 更新离线构建说明`

---

## 四、本地验证清单（提交 PR 前必跑）

### 1. Rust 离线检查（顺序执行）

```powershell
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
# 必须单独运行，防止 workspace 特性合并触发测试隔离豁免
cargo test --locked -p galvault-core --test production_mount_guard
cargo test --locked --workspace
```

### 2. 前端离线检查与构建

```powershell
Push-Location apps\host-app
npm.cmd ci
npm.cmd run typecheck
npm.cmd test
npm.cmd run build
Pop-Location
```

### 3. PowerShell 构建脚本自检

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests\build_sanitization_tests.ps1
```

### 4. 真机沙盒冒烟（改动沙盒、运行库、桥接或持久化时）

涉及 `guest-agent` 或沙盒调度逻辑时，请先执行 `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-guest-agent.ps1` 重编静态守护程序，再按 [测试入口](tests/README.md) 在独立临时目录**严格单实例串行**运行带 `-- --ignored --exact --test-threads=1` 的真机冒烟，并确认前后 `wsb list --raw` 均为 `{"WindowsSandboxEnvironments":[]}`。

---

## 五、许可说明

向本仓库提交贡献即表示你同意你的贡献按仓库根目录的 [GNU GPL v3.0 only](LICENSE) 许可协议以及 [LICENSE_EXCEPTION.md](LICENSE_EXCEPTION.md) 中声明的第 7 条链接例外条款进行授权。
