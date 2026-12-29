//! Stage 2 (`v0.5-cabin` 精装游戏舱) 真机 `wsb.exe` 免安装运行库装配与快照时光机冒烟验收测试。
//!
//! 真机冒烟仅在独占沙盒与隔离测试目录中运行。
//! 1. 标记 `#[ignore]`，日常并发 `cargo test` 不触发沙盒；真机验收通过 `--ignored --test-threads=1` 单线独占执行；
//! 2. 仅使用本次测试的隔离仓 `%TEMP%\galvault-e2e-stage2-<pid>-<id>\vault`；
//! 3. 完整覆盖：
//!    - 编译内嵌彩色 `.res` 图标资源的无害模拟程序 + `Game.ini` (`RTP=RPGVXAce`) 裸包入库，验证自动提取 `detected_rtp`、`icon_png_base64`、`theme_color_hex`；
//!    - 通过 `service.import_local_runtime_package` 导入本地构造的无害绿色测试 ZIP 包（`NotoCjkJpFonts` / `OpenAlSoft` / `RpgMakerVxAceRtp`），验证 `.galvault_receipt.json` 状态为 `Verified`；
//!    - 在真实 Windows Sandbox 内验证 `AddFontResourceW` 加载字体 >= 1 款、子进程 `PATH` 前置包含 `openal_soft` 的对应架构目录、`HKCU\Software\Enterbrain\RGSS3\RTP` 下 `RPGVXAce` 精确映射，并写入存档与 `Stage2Vendor` 注册表；
//!    - 退出回收后断言自动生成 1 份 `SnapshotKind::Auto` 快照、`game_hkcu.reg` 含 `Stage2Vendor` 且未被 `Enterbrain` RTP 注册表污染；
//!    - 创建手动永久快照 `"关键选项前手动存档"` -> 模拟覆写 `"误选坏结局存档"` -> `restore_snapshot` 一键回滚 -> 断言 `SavedGames\route_a.sav` 100% 恢复为 `"分支A干净存档"`；
//!    - 彻底清理临时目录并确认 `wsb list --raw` 归零。

#[allow(dead_code)]
mod common;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use galvault_core::{
    GameStorageMode, GpuMode, NetworkMode, RtpKind, RuntimeModuleId, SandboxPolicy,
    SandboxProvider, SnapshotKind, VaultLayout,
};
use galvault_host::pe_icon::{PNG_SIGNATURE, encode_rgba_png_deflate};
use galvault_host::runtime_pack::{
    RECEIPT_FILE_NAME, ReqwestOfficialFetcher, RuntimeInstallOrigin, RuntimeModuleReceipt,
    RuntimePackManager, RuntimeVerificationState, compute_file_sha256_hex, load_embedded_manifest,
};
use galvault_host::{
    AppSettings, ENV_CONFIG_DIR, ENV_VAULT_PATH, GalVaultService, ImportGameFolderRequest,
    NoopSessionEventSink, SettingsStore, UpdateGameProfileRequest, VaultDb, WsbProvider,
};
use serde_json::Value;
use uuid::Uuid;
use zip::write::SimpleFileOptions;

const CLEAN_SAVE_CONTENT: &str = "分支A干净存档";
const POLLUTED_SAVE_CONTENT: &str = "误选坏结局存档";
const MANUAL_SNAPSHOT_NOTE: &str = "关键选项前手动存档";

/// 测试隔离环境 RAII 清理守卫：即使断言 panic 也确保停止沙盒并彻底清理 `%TEMP%\galvault-e2e-stage2-*`。
struct IsolatedStage2Guard {
    root_dir: PathBuf,
    service: Option<Arc<GalVaultService>>,
}

impl IsolatedStage2Guard {
    fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            service: None,
        }
    }

    fn bind_service(&mut self, service: Arc<GalVaultService>) {
        self.service = Some(service);
    }

    fn cleanup_now(&mut self) {
        if let Some(svc) = self.service.take() {
            // 启动未确认时 ID 为空，此时强制回收可能波及其他新增实例。
            for _ in 0..2 {
                let Ok(Some(session)) = svc.get_active_session() else {
                    break;
                };
                if session.sandbox_id.trim().is_empty() {
                    eprintln!("沙盒归属未确认，跳过强制回收");
                    break;
                }
                match svc.stop_active_game() {
                    Ok(()) => break,
                    Err(err) => eprintln!("回收测试沙盒 {} 失败：{err}", session.sandbox_id),
                }
            }
            if !svc.wait_for_session_idle(Duration::from_secs(10)) {
                eprintln!("等待测试会话收尾超时");
            }
        }

        remove_dir_with_retries(&self.root_dir, 15, Duration::from_millis(250));
    }
}

impl Drop for IsolatedStage2Guard {
    fn drop(&mut self) {
        self.cleanup_now();
    }
}

fn remove_dir_with_retries(dir: &Path, attempts: usize, backoff: Duration) {
    for _ in 0..attempts {
        if !dir.exists() {
            return;
        }
        if fs::remove_dir_all(dir).is_ok() && !dir.exists() {
            return;
        }
        thread::sleep(backoff);
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("应能从 CARGO_MANIFEST_DIR 回溯定位工作区根目录")
        .to_path_buf()
}

/// 向标准 32-bit Windows Binary Resource (`.res`) 缓冲区追加一条数值 Ordinal 资源记录（自动 4 字节对齐）。
fn push_res_ordinal_record(
    buf: &mut Vec<u8>,
    res_type: u16,
    res_id: u16,
    memory_flags: u16,
    lang_id: u16,
    data: &[u8],
) {
    let data_size = data.len() as u32;
    let header_size: u32 = 32;
    buf.extend_from_slice(&data_size.to_le_bytes());
    buf.extend_from_slice(&header_size.to_le_bytes());
    buf.extend_from_slice(&0xFFFFu16.to_le_bytes());
    buf.extend_from_slice(&res_type.to_le_bytes());
    buf.extend_from_slice(&0xFFFFu16.to_le_bytes());
    buf.extend_from_slice(&res_id.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    buf.extend_from_slice(&memory_flags.to_le_bytes());
    buf.extend_from_slice(&lang_id.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // Version
    buf.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    buf.extend_from_slice(data);
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

/// 生成包含 64x64 亮青蓝色 PNG 图标帧的合法 `.res` 资源文件字节流，供 MSVC `link.exe` 直接链接进 PE `.rsrc` 节。
fn build_cabin_icon_res_bytes() -> Vec<u8> {
    let side = 64u32;
    let mut rgba = Vec::with_capacity((side * side * 4) as usize);
    for y in 0..side {
        for x in 0..side {
            // 渲染电光青蓝主色调 (#0EA5E9) 搭配中心高亮方块，确保饱和度充足、主色调提取稳定
            let is_accent = (16..48).contains(&x) && (16..48).contains(&y);
            if is_accent {
                rgba.extend_from_slice(&[56, 189, 248, 255]); // #38BDF8
            } else {
                rgba.extend_from_slice(&[14, 165, 233, 255]); // #0EA5E9
            }
        }
    }
    let png_payload = encode_rgba_png_deflate(side, side, &rgba).expect("编码测试图标 PNG 应成功");

    // GRPICONDIR (6 bytes) + 1 * GRPICONDIRENTRY (14 bytes) = 20 bytes
    let mut grp_data = Vec::with_capacity(20);
    grp_data.extend_from_slice(&0u16.to_le_bytes()); // idReserved = 0
    grp_data.extend_from_slice(&1u16.to_le_bytes()); // idType = 1 (Icon)
    grp_data.extend_from_slice(&1u16.to_le_bytes()); // idCount = 1
    grp_data.push(side as u8); // bWidth = 64
    grp_data.push(side as u8); // bHeight = 64
    grp_data.push(0); // bColorCount
    grp_data.push(0); // bReserved
    grp_data.extend_from_slice(&1u16.to_le_bytes()); // wPlanes = 1
    grp_data.extend_from_slice(&32u16.to_le_bytes()); // wBitCount = 32
    grp_data.extend_from_slice(&(png_payload.len() as u32).to_le_bytes()); // dwBytesInRes
    grp_data.extend_from_slice(&1u16.to_le_bytes()); // nID = 1

    let mut res = Vec::new();
    // 0. 32 字节标准 .res 引导空记录头
    push_res_ordinal_record(&mut res, 0, 0, 0, 0, &[]);
    // 1. RT_ICON (3), ID = 1
    push_res_ordinal_record(&mut res, 3, 1, 0x1010, 0x0409, &png_payload);
    // 2. RT_GROUP_ICON (14), ID = 1
    push_res_ordinal_record(&mut res, 14, 1, 0x1030, 0x0409, &grp_data);
    res
}

fn compile_cabin_mock_game_with_icon(build_dir: &Path, output_exe: &Path) {
    let fixture_src = workspace_root()
        .join("tests")
        .join("fixtures")
        .join("mock_stage2_cabin_game.rs");
    assert!(
        fixture_src.is_file(),
        "未找到第二关模拟游戏源码文件：{:?}",
        fixture_src
    );

    fs::create_dir_all(build_dir).expect("创建临时构建目录应成功");
    if let Some(parent) = output_exe.parent() {
        fs::create_dir_all(parent).expect("创建模拟游戏输出目录应成功");
    }

    let res_path = build_dir.join("cabin_icon.res");
    fs::write(&res_path, build_cabin_icon_res_bytes()).expect("写入 cabin_icon.res 应成功");
    let link_res_arg = format!("link-arg={}", res_path.display());

    let output = Command::new("rustc")
        .args([
            "--edition=2024",
            "-O",
            "-C",
            "target-feature=+crt-static",
            "-C",
            "link-arg=/SUBSYSTEM:WINDOWS",
            "-C",
            &link_res_arg,
        ])
        .arg(&fixture_src)
        .arg("-o")
        .arg(output_exe)
        .output()
        .expect("调用 rustc 编译 CabinGame.exe 应成功");

    assert!(
        output.status.success(),
        "编译内嵌图标的 CabinGame.exe 失败：\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output_exe.is_file(), "CabinGame.exe 产物必须存在");
}

fn write_zip_package(zip_path: &Path, entries: &[(&str, &[u8])]) -> String {
    if let Some(parent) = zip_path.parent() {
        fs::create_dir_all(parent).expect("创建测试包目录应成功");
    }
    let file = fs::File::create(zip_path).expect("创建测试 ZIP 文件应成功");
    let mut writer = zip::ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    for (name, bytes) in entries {
        writer
            .start_file(*name, opts)
            .expect("写入测试 ZIP 条目头应成功");
        writer
            .write_all(bytes)
            .expect("写入测试 ZIP 条目内容应成功");
    }
    writer.finish().expect("封口测试 ZIP 归档应成功");

    compute_file_sha256_hex(zip_path).expect("计算测试 ZIP SHA-256 应成功")
}

fn read_host_safe_system_font() -> Vec<u8> {
    let candidates = [
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\tahoma.ttf",
    ];
    for cand in candidates {
        let p = Path::new(cand);
        if p.is_file()
            && let Ok(bytes) = fs::read(p)
            && !bytes.is_empty()
        {
            return bytes;
        }
    }
    panic!("未能在 C:\\Windows\\Fonts 下找到系统自带安全测试字体文件（arial.ttf 等）");
}

fn decode_utf16le_reg_file(bytes: &[u8]) -> String {
    assert!(
        bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xFE && bytes.len().is_multiple_of(2),
        "game_hkcu.reg 必须为带 0xFF 0xFE BOM 的偶数长度 UTF-16LE 文件（实际长度={}）",
        bytes.len()
    );
    let units: Vec<u16> = bytes[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    String::from_utf16(&units).expect("game_hkcu.reg 必须为合法无损的 UTF-16LE 文本")
}

/// 从 `agent_debug.log` 中解析 `AddFontResourceW` 动态挂载成功的字体文件数与字体面数。
fn parse_loaded_font_counts_from_log(debug_log: &str) -> Option<(usize, u32)> {
    // 兼容 v1.1+ 新格式："思源日文字体：加载 X/Y 个字体文件，共 Z 个字体面"
    // 以及旧格式："思源日文字体桌面会话动态挂载完成：成功加载 X/Y 个字体文件（共 Z 个字体面）"
    let patterns = [
        ("思源日文字体：加载 ", "，共 "),
        ("思源日文字体桌面会话动态挂载完成：成功加载 ", "（共 "),
    ];
    for line in debug_log.lines() {
        for (marker, faces_marker) in patterns {
            if let Some(rest) = line.split(marker).nth(1) {
                let loaded_files_str = rest.split('/').next()?.trim();
                let loaded_files: usize = loaded_files_str.parse().ok()?;
                let faces_part = rest.split(faces_marker).nth(1)?;
                let faces_str = faces_part.split(" 个字体面").next()?.trim();
                let loaded_faces: u32 = faces_str.parse().ok()?;
                return Some((loaded_files, loaded_faces));
            }
        }
    }
    None
}

fn dump_stage2_diagnostics(vault: &VaultLayout, game_id: &str) -> String {
    let Ok(profile_dir) = vault.profile_dir(game_id) else {
        return "无法解析 profile_dir".to_string();
    };
    let mut diag = String::new();
    for file_name in [
        "agent_status.json",
        "agent_debug.log",
        "cabin_game_error.log",
        "e2e_stage2_evidence.json",
    ] {
        let p = profile_dir.join(file_name);
        if let Ok(content) = fs::read_to_string(&p) {
            diag.push_str(&format!("\n--- {file_name} ---\n{content}\n"));
        }
    }
    diag
}

#[test]
#[ignore = "需独占真实 Windows Sandbox (wsb.exe)，请使用 --ignored --test-threads=1 串行验收"]
fn stage2_cabin_runtime_and_snapshot_real_wsb_e2e_smoke() {
    let wsb_provider = Arc::new(WsbProvider::new());
    let initial_running = wsb_provider.list().expect("预检 wsb list --raw 应成功");
    assert!(
        initial_running.is_empty(),
        "真机冒烟开始前发现已有运行中的沙盒实例，请确认单线独占执行：{initial_running:?}"
    );

    let short_id = &Uuid::new_v4().simple().to_string()[..8];
    let temp_root = std::env::temp_dir().join(format!(
        "galvault-e2e-stage2-{}-{}",
        std::process::id(),
        short_id
    ));
    fs::create_dir(&temp_root).expect("创建本次测试独占的临时目录");
    let mut guard = IsolatedStage2Guard::new(temp_root.clone());

    let build_dir = temp_root.join("build");
    let config_dir = temp_root.join("config");
    let local_pkgs_dir = temp_root.join("local_packages");
    let source_game_dir = temp_root.join("source_cabin_game");
    let vault_dir = temp_root.join("vault");

    // =========================================================================
    // 步骤 1：构造带内嵌彩色图标与 Game.ini (RTP=RPGVXAce) 裸包的无害模拟游戏并验证入库提取
    // =========================================================================
    let cabin_exe_src = source_game_dir.join("CabinGame.exe");
    compile_cabin_mock_game_with_icon(&build_dir, &cabin_exe_src);

    let game_ini_content = "[Game]\r\nLibrary=System\\RGSS301.dll\r\nScripts=Data\\Scripts.rvdata2\r\nTitle=CabinGame\r\nRTP=RPGVXAce\r\n";
    fs::write(
        source_game_dir.join("Game.ini"),
        game_ini_content.as_bytes(),
    )
    .expect("写入 Game.ini 精简裸包配置应成功");

    // 预构建本地无害绿色运行库测试 ZIP 包并记录各自精确 SHA-256
    let font_bytes = read_host_safe_system_font();
    let fonts_zip_path = local_pkgs_dir.join("noto_cjk_jp_stage2_test.zip");
    let fonts_zip_sha = write_zip_package(
        &fonts_zip_path,
        &[
            ("NotoSansCJKjp-Regular.otf", &font_bytes),
            ("arial_stage2_probe.ttf", &font_bytes),
        ],
    );

    let openal_zip_path = local_pkgs_dir.join("openal_soft_stage2_test.zip");
    let openal_zip_sha = write_zip_package(
        &openal_zip_path,
        &[
            (
                "bin/Win32/soft_oal.dll",
                &common::pe_machine_fixture(0x014c, b"OpenAL x86"),
            ),
            (
                "bin/Win64/soft_oal.dll",
                &common::pe_machine_fixture(0x8664, b"OpenAL x64"),
            ),
            ("openal_stage2_marker.txt", b"openal-soft-ready"),
        ],
    );

    let rtp_zip_path = local_pkgs_dir.join("rmvxace_rtp_stage2_test.zip");
    let rtp_zip_sha = write_zip_package(
        &rtp_zip_path,
        &[
            ("Graphics/System/Window.png", b"\x89PNG\r\n\x1a\nRTP-WINDOW"),
            ("Audio/BGM/CabinTheme.ogg", b"OggS-HARMLESS-RTP-BGM"),
        ],
    );

    let mut test_manifest = load_embedded_manifest().expect("加载内嵌运行库白名单清单应成功");
    for entry in &mut test_manifest.modules {
        match entry.module_id {
            RuntimeModuleId::NotoCjkJpFonts => entry.expected_sha256 = Some(fonts_zip_sha.clone()),
            RuntimeModuleId::OpenAlSoft => entry.expected_sha256 = Some(openal_zip_sha.clone()),
            RuntimeModuleId::RpgMakerVxAceRtp => entry.expected_sha256 = Some(rtp_zip_sha.clone()),
            _ => {}
        }
    }
    let runtime_manager = RuntimePackManager::with_fetcher_and_manifest(
        test_manifest,
        Arc::new(ReqwestOfficialFetcher::new()),
    )
    .expect("构造带测试包 SHA-256 指纹锁定的 RuntimePackManager 应成功");

    let settings_store = SettingsStore::new(&config_dir);
    assert_eq!(
        settings_store.effective_config_dir(),
        config_dir,
        "{ENV_CONFIG_DIR} 不得覆盖本次测试的临时配置目录"
    );
    assert!(
        !std::env::var(ENV_VAULT_PATH).is_ok_and(|value| !value.trim().is_empty()),
        "请清除 {ENV_VAULT_PATH}，以便使用临时 Vault"
    );
    let saved_settings = settings_store
        .save(&AppSettings {
            vault_path: vault_dir.to_string_lossy().into_owned(),
            theme_mode: "dark".to_string(),
            shelf_view_mode: "shelf3d".to_string(),
            ..AppSettings::default()
        })
        .expect("构造服务前预置隔离配置应成功");

    let service = Arc::new(
        GalVaultService::new(
            settings_store,
            Arc::clone(&wsb_provider) as Arc<dyn SandboxProvider>,
            Arc::new(NoopSessionEventSink),
        )
        .unwrap()
        .with_runtime_pack_manager(runtime_manager),
    );
    guard.bind_service(Arc::clone(&service));

    let settings = service.get_app_settings().expect("读取生效的隔离配置");
    assert_eq!(Path::new(&settings.vault_path), vault_dir);
    let initialized = service
        .update_app_settings(settings)
        .expect("初始化第二关隔离 Vault 配置应成功");
    assert_eq!(initialized, saved_settings);
    assert!(vault_dir.is_dir(), "隔离 Vault 目录应已创建");
    let vault = saved_settings
        .vault_layout()
        .expect("解析隔离 VaultLayout 应成功");

    let scan_res = service
        .scan_folder_candidates(&source_game_dir.to_string_lossy())
        .expect("零执行扫描候选游戏文件夹应成功");
    assert_eq!(scan_res.detected_rtp, Some(RtpKind::RpgMakerVxAce));
    assert_eq!(scan_res.exe_candidates, vec!["CabinGame.exe".to_string()]);

    let imported = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: source_game_dir.to_string_lossy().into_owned(),
            title: "精装游戏舱真机验收作品".to_string(),
            exe_relative_path: "CabinGame.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy {
                gpu_mode: GpuMode::AutoVgpu,
                network_mode: NetworkMode::Disabled,
                game_dir_read_only: true,
                ..SandboxPolicy::default()
            },
            tags: Some(vec!["Stage2".to_string(), "Cabin".to_string()]),
            cover_image_path: None,
            detected_engine: None,
        })
        .expect("导入带图标与 RPGVXAce 裸包特征的游戏目录应成功");

    assert_eq!(imported.storage_mode, GameStorageMode::ManagedInVault);
    assert_eq!(
        imported.detected_rtp,
        Some(RtpKind::RpgMakerVxAce),
        "入库时必须自动识别 Game.ini 中的 RTP=RPGVXAce 精简包依赖"
    );
    let icon_b64 = imported
        .icon_png_base64
        .as_deref()
        .expect("入库时必须从 CabinGame.exe 静态提取出高清图标 Base64");
    let decoded_png = BASE64_STANDARD
        .decode(icon_b64)
        .expect("icon_png_base64 必须为合法 Base64");
    assert!(
        decoded_png.starts_with(&PNG_SIGNATURE),
        "提取出的图标解码后必须为合法 PNG 二进制流"
    );
    let theme_hex = imported
        .theme_color_hex
        .as_deref()
        .expect("入库时必须自动计算出 #RRGGBB 主色调");
    assert!(
        theme_hex.len() == 7
            && theme_hex.starts_with('#')
            && theme_hex[1..].bytes().all(|b| b.is_ascii_hexdigit()),
        "theme_color_hex 格式必须为 #RRGGBB，实际={theme_hex}"
    );
    let game_id = imported.game_id.clone();

    // =========================================================================
    // 步骤 2：通过 service.import_local_runtime_package 导入 3 项绿色运行库并验证 Verified
    // =========================================================================
    for (module_id, pkg_path) in [
        (RuntimeModuleId::NotoCjkJpFonts, &fonts_zip_path),
        (RuntimeModuleId::OpenAlSoft, &openal_zip_path),
        (RuntimeModuleId::RpgMakerVxAceRtp, &rtp_zip_path),
    ] {
        let status = service
            .import_local_runtime_package(module_id, &pkg_path.to_string_lossy())
            .unwrap_or_else(|e| panic!("本地导入运行库 {:?} 失败：{e}", module_id));
        assert!(status.installed, "运行库 {:?} 应标记为已安装", module_id);
        assert_eq!(
            status.verification_state,
            RuntimeVerificationState::Verified,
            "运行库 {:?} 校验状态必须为 Verified",
            module_id
        );

        let receipt_path = vault
            .runtime_pack_dir()
            .join(module_id.subdir_name())
            .join(RECEIPT_FILE_NAME);
        assert!(
            receipt_path.is_file(),
            "运行库子目录必须生成回执文件 {:?}",
            receipt_path
        );
        let receipt: RuntimeModuleReceipt = serde_json::from_str(
            &fs::read_to_string(&receipt_path).expect("读取 .galvault_receipt.json 应成功"),
        )
        .expect("解析 .galvault_receipt.json 应成功");
        assert_eq!(receipt.origin, RuntimeInstallOrigin::LocalImportVerified);
        assert!(!receipt.files.is_empty());

        let reverified = service
            .verify_runtime_module(module_id)
            .expect("复核运行库完整性应成功");
        assert_eq!(
            reverified.verification_state,
            RuntimeVerificationState::Verified
        );
    }

    let all_statuses = service
        .list_runtime_pack_status()
        .expect("列出全部 11 项运行库状态应成功");
    assert_eq!(all_statuses.len(), RuntimeModuleId::ALL.len());

    // =========================================================================
    // 步骤 3：启用运行库模块与退出自动快照，在真实 Windows Sandbox 内运行验证程序
    // =========================================================================
    let updated_profile = service
        .update_game_profile(UpdateGameProfileRequest {
            game_id: game_id.clone(),
            title: None,
            exe_relative_path: None,
            cover_image_path: None,
            clear_cover_image: None,
            tags: None,
            is_favorite: Some(true),
            policy: Some(galvault_host::service::SandboxPolicyUpdate {
                gpu_mode: Some(GpuMode::AutoVgpu),
                network_mode: Some(NetworkMode::Disabled),
                game_dir_read_only: Some(true),
                auto_snapshot_on_exit: Some(true),
                enabled_runtime_modules: Some(vec![
                    RuntimeModuleId::NotoCjkJpFonts,
                    RuntimeModuleId::OpenAlSoft,
                    RuntimeModuleId::RpgMakerVxAceRtp,
                ]),
                ..Default::default()
            }),
            ..Default::default()
        })
        .expect("更新单游戏运行库与自动快照策略应成功");
    assert!(updated_profile.policy.auto_snapshot_on_exit);
    assert_eq!(updated_profile.policy.enabled_runtime_modules.len(), 3);

    let session_info = service
        .launch_game(&game_id, None)
        .expect("真实拉起第二关精装游戏舱 Windows Sandbox 会话应成功");
    assert!(!session_info.sandbox_id.is_empty());

    assert!(
        service.wait_for_session_idle(Duration::from_secs(75)),
        "等待第二关沙盒会话正常退出并回收超时！诊断信息：{}",
        dump_stage2_diagnostics(&vault, &game_id)
    );
    assert!(
        service.get_active_session().unwrap().is_none(),
        "沙盒回收后活跃会话槽位必须归零"
    );

    let profile_dir = vault.profile_dir(&game_id).unwrap();
    let debug_log_text =
        fs::read_to_string(profile_dir.join("agent_debug.log")).unwrap_or_else(|e| {
            panic!(
                "读取 agent_debug.log 失败（{e}）！诊断：{}",
                dump_stage2_diagnostics(&vault, &game_id)
            )
        });
    let (loaded_font_files, loaded_font_faces) = parse_loaded_font_counts_from_log(&debug_log_text)
        .unwrap_or_else(|| {
            panic!(
                "未在 agent_debug.log 中找到 AddFontResourceW 成功挂载日志！日志全文：\n{debug_log_text}"
            )
        });
    assert!(
        loaded_font_files >= 1 && loaded_font_faces >= 1,
        "AddFontResourceW 必须至少成功挂载 >= 1 款字体（实际加载文件={loaded_font_files}，字体面={loaded_font_faces}）"
    );

    let evidence_path = profile_dir.join("e2e_stage2_evidence.json");
    assert!(
        evidence_path.is_file(),
        "未找到沙盒内证据文件 {:?}！诊断信息：{}",
        evidence_path,
        dump_stage2_diagnostics(&vault, &game_id)
    );
    let evidence: Value =
        serde_json::from_str(&fs::read_to_string(&evidence_path).unwrap()).unwrap();

    assert_eq!(
        evidence["openalInPath"],
        Value::Bool(true),
        "游戏子进程 PATH 必须包含对应架构的 OpenAL 目录：{evidence}"
    );
    assert_eq!(
        evidence["openalPrepended"],
        Value::Bool(true),
        "对应架构的 OpenAL 目录必须位于系统 System32 之前：{evidence}"
    );
    assert_eq!(
        evidence["openalDllReadable"],
        Value::Bool(true),
        "归一化生成的 OpenAL32.dll 在沙盒内必须可读：{evidence}"
    );
    assert_eq!(
        evidence["rtpMatched"],
        Value::Bool(true),
        "HKCU\\Software\\Enterbrain\\RGSS3\\RTP 下 RPGVXAce 必须指向只读 RTP 仓：{evidence}"
    );
    assert_eq!(
        evidence["rtpActual"],
        Value::String(r"C:\GalVault\RuntimePack\rpgmaker_rtp\vxace".to_string())
    );
    assert_eq!(
        evidence["rtpWindowPngReadable"],
        Value::Bool(true),
        "沙盒内只读 RTP 素材 Window.png 必须可读：{evidence}"
    );
    assert_eq!(
        evidence["runtimePackDenied"],
        Value::Bool(true),
        "只读 RuntimePack 必须拒绝沙盒内写入篡改：{evidence}"
    );
    assert_eq!(
        evidence["specFileReadable"],
        Value::Bool(true),
        "只读 C:\\GalVault\\Spec\\launch_spec.json 必须在沙盒内可读：{evidence}"
    );
    assert_eq!(
        evidence["specDirDenied"],
        Value::Bool(true),
        "只读 C:\\GalVault\\Spec 目录必须拒绝沙盒内写入篡改：{evidence}"
    );
    assert_eq!(
        evidence["legacyProfileSpecAbsent"],
        Value::Bool(true),
        "旧版 Profiles/<GameID>/launch_spec.json 在沙盒内必须不存在：{evidence}"
    );
    assert_eq!(
        evidence["snapshotsHiddenFromSandbox"],
        Value::Bool(true),
        "沙盒内必须完全看不到宿主机快照仓：{evidence}"
    );
    assert!(
        !vault.legacy_launch_spec_path(&game_id).unwrap().exists(),
        "宿主机旧版 Profiles/<GameID>/launch_spec.json 必须不存在"
    );
    assert!(
        !vault.legacy_game_snapshots_dir(&game_id).unwrap().exists(),
        "宿主机旧版 Profiles/<GameID>/Snapshots 必须不存在"
    );

    // =========================================================================
    // 步骤 4：断言自动生成 1 份 Auto 快照于宿主机独占 Snapshots 仓并落库非空 SHA-256，
    // 且 game_hkcu.reg 含 Stage2Vendor 而无 Enterbrain 污染
    // =========================================================================
    let route_a_sav_path = vault
        .saves_dir(&game_id)
        .unwrap()
        .join("SavedGames")
        .join("route_a.sav");
    let actual_save = fs::read_to_string(&route_a_sav_path)
        .expect("退出后宿主机 Saves\\SavedGames\\route_a.sav 必须存在");
    assert_eq!(actual_save, CLEAN_SAVE_CONTENT);

    let auto_snapshots = service
        .list_snapshots(&game_id)
        .expect("列出游戏快照列表应成功");
    assert_eq!(
        auto_snapshots.len(),
        1,
        "启用 auto_snapshot_on_exit 后首次正常退出必须自动生成 1 份快照，实际={auto_snapshots:?}"
    );
    assert_eq!(auto_snapshots[0].kind, SnapshotKind::Auto);
    assert!(auto_snapshots[0].size_bytes > 0);
    let auto_snap_zip_path = vault
        .game_snapshots_dir(&game_id)
        .unwrap()
        .join(&auto_snapshots[0].file_name);
    assert!(
        auto_snap_zip_path.is_file(),
        "自动快照 ZIP 文件必须落盘于宿主机独占 <Vault>\\Snapshots\\<GameID>：{:?}",
        auto_snap_zip_path
    );
    assert!(
        !auto_snap_zip_path.starts_with(vault.profiles_dir()),
        "自动快照严禁位于可挂载的 Profiles 目录下：{:?}",
        auto_snap_zip_path
    );
    {
        let db = VaultDb::open_if_exists(&vault)
            .expect("打开隔离测试 VaultDb 应成功")
            .expect("VaultDb 必须已创建");
        let (_, stored_sha) = db
            .get_snapshot_with_sha256(&game_id, &auto_snapshots[0].snapshot_id)
            .expect("查询自动快照 SHA-256 应成功")
            .expect("自动快照记录必须存在");
        let actual_sha =
            compute_file_sha256_hex(&auto_snap_zip_path).expect("计算自动快照文件 SHA-256 应成功");
        assert_eq!(
            stored_sha.len(),
            64,
            "SQLite 落库的自动快照 SHA-256 必须为非空 64 位十六进制：{stored_sha:?}"
        );
        assert_eq!(
            stored_sha, actual_sha,
            "SQLite 落库的自动快照 SHA-256 必须与磁盘文件一致"
        );
    }

    let reg_path = vault.registry_file_path(&game_id).unwrap();
    assert!(reg_path.is_file(), "必须导出 Registry\\game_hkcu.reg");
    let reg_text = decode_utf16le_reg_file(&fs::read(&reg_path).unwrap());
    assert!(
        reg_text.contains("Stage2Vendor") && reg_text.contains("CabinGame"),
        "game_hkcu.reg 必须包含游戏自身写入的 Stage2Vendor\\CabinGame 子键：{reg_text}"
    );
    assert!(
        reg_text.contains(CLEAN_SAVE_CONTENT),
        "game_hkcu.reg 必须无损保留中文键值：{reg_text}"
    );
    assert!(
        !reg_text.to_ascii_lowercase().contains("enterbrain"),
        "game_hkcu.reg 严禁被只读运行库预映射的 Enterbrain RTP 注册表污染：{reg_text}"
    );

    // =========================================================================
    // 步骤 5：创建手动永久快照 -> 模拟覆写污染存档 -> 一键回滚验证 100% 还原
    // =========================================================================
    let manual_snap = service
        .create_manual_snapshot(&game_id, Some(MANUAL_SNAPSHOT_NOTE.to_string()))
        .expect("创建关键选项前手动永久快照应成功");
    assert_eq!(manual_snap.kind, SnapshotKind::Manual);
    assert_eq!(manual_snap.note.as_deref(), Some(MANUAL_SNAPSHOT_NOTE));
    let manual_snap_zip_path = vault
        .game_snapshots_dir(&game_id)
        .unwrap()
        .join(&manual_snap.file_name);
    assert!(
        manual_snap_zip_path.is_file(),
        "手动快照必须落盘于宿主机独占 <Vault>\\Snapshots\\<GameID>"
    );
    {
        let db = VaultDb::open_if_exists(&vault)
            .expect("打开隔离测试 VaultDb 应成功")
            .expect("VaultDb 必须已创建");
        let (_, stored_sha) = db
            .get_snapshot_with_sha256(&game_id, &manual_snap.snapshot_id)
            .expect("查询手动快照 SHA-256 应成功")
            .expect("手动快照记录必须存在");
        let actual_sha =
            compute_file_sha256_hex(&manual_snap_zip_path).expect("计算手动快照 SHA-256 应成功");
        assert_eq!(stored_sha.len(), 64);
        assert_eq!(stored_sha, actual_sha);
    }

    let all_snaps = service.list_snapshots(&game_id).unwrap();
    assert_eq!(
        all_snaps.len(),
        2,
        "当前应同时存在 1 份手动快照与 1 份自动快照"
    );

    // 模拟玩家误入坏结局覆写存档文件
    fs::write(&route_a_sav_path, POLLUTED_SAVE_CONTENT.as_bytes())
        .expect("模拟覆写坏结局存档应成功");
    assert_eq!(
        fs::read_to_string(&route_a_sav_path).unwrap(),
        POLLUTED_SAVE_CONTENT
    );

    let restored_meta = service
        .restore_snapshot(&game_id, &manual_snap.snapshot_id)
        .expect("调用 restore_snapshot 一键回滚至手动快照应成功");
    assert_eq!(restored_meta.snapshot_id, manual_snap.snapshot_id);

    let restored_save =
        fs::read_to_string(&route_a_sav_path).expect("回滚后 SavedGames\\route_a.sav 必须存在");
    assert_eq!(
        restored_save, CLEAN_SAVE_CONTENT,
        "快照回滚后 SavedGames\\route_a.sav 必须 100% 恢复为「分支A干净存档」"
    );

    // =========================================================================
    // 步骤 6：彻底清理临时目录并确认 wsb list --raw 归零
    // =========================================================================
    guard.cleanup_now();
    assert!(
        !temp_root.exists(),
        "验收结束后临时目录 {:?} 必须已彻底删除",
        temp_root
    );

    let final_running = wsb_provider.list().expect("收尾核验 wsb list --raw 应成功");
    assert!(
        final_running.is_empty(),
        "收尾核验 wsb list --raw 必须为空 []，实际={final_running:?}"
    );
}
