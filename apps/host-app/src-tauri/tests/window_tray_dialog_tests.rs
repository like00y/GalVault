//! 无边框现代窗口配置、本地资源协议、系统托盘防误关守护与原生 COM 对话框离线单元测试。
//!
//! 测试红线遵守声明：
//! - 全程纯离线静态与内存逻辑校验，**严禁弹出任何阻塞式 GUI 模态框**；
//! - **严禁调用真实 `wsb.exe`**，**严禁触碰 `D:\GalVaultData`**。

mod common;

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use galvault_host::ActiveSessionInfo;
use galvault_host::native_dialog::{
    DialogFilterSpec, FileDialogFilterKind, encode_wide_null, filter_specs_for_kind,
    is_dialog_cancelled_hresult, parse_file_dialog_filter_kind, pick_file_blocking,
    pick_folder_blocking, prepare_optional_default_dir, sanitize_selected_dialog_path,
};
use galvault_host::tray::{
    TRAY_DEFAULT_TOOLTIP, TRAY_STATUS_IDLE_TEXT, format_tray_status_text, format_tray_tooltip,
    should_hide_to_tray_on_close,
};
use serde_json::Value;
use windows::core::HRESULT;

fn manifest_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn tauri_conf_enables_frameless_main_window_and_asset_protocol() {
    let conf_path = manifest_dir().join("tauri.conf.json");
    let raw = fs::read_to_string(&conf_path).expect("读取 tauri.conf.json");
    let json: Value = serde_json::from_str(&raw).expect("解析 tauri.conf.json");

    let windows = json["app"]["windows"]
        .as_array()
        .expect("app.windows 必须为数组");
    assert!(!windows.is_empty(), "至少包含一个主窗口配置");

    let main_win = windows
        .iter()
        .find(|w| w["label"].as_str() == Some("main"))
        .expect("必须包含 label=main 的主窗口");

    assert_eq!(
        main_win["decorations"].as_bool(),
        Some(false),
        "主窗口必须设置 decorations = false 以启用现代无边框窗口"
    );
    assert_eq!(main_win["center"].as_bool(), Some(true));
    assert_eq!(main_win["dragDropEnabled"].as_bool(), Some(true));
    assert_eq!(main_win["width"].as_u64(), Some(1280));
    assert_eq!(main_win["height"].as_u64(), Some(820));

    let security = &json["app"]["security"];
    let csp = security["csp"].as_str().expect("必须配置生产 CSP");
    assert!(
        csp.split(';')
            .any(|directive| directive.trim() == "script-src 'self'")
    );
    assert!(
        csp.contains("img-src 'self' asset: https://asset.localhost http://asset.localhost data:")
    );
    assert!(csp.contains("object-src 'none'"));

    let capabilities = security["capabilities"]
        .as_array()
        .expect("security.capabilities 必须为数组");
    assert!(
        capabilities.iter().any(|c| c.as_str() == Some("default")),
        "必须保留 default capability"
    );

    let asset_protocol = &security["assetProtocol"];
    assert_eq!(
        asset_protocol["enable"].as_bool(),
        Some(true),
        "必须开启 assetProtocol.enable = true 以支持 convertFileSrc 本地封面图加载"
    );
    let scopes = asset_protocol["scope"]
        .as_array()
        .expect("assetProtocol.scope 必须为数组");
    assert!(scopes.is_empty(), "静态资源范围必须为空");
}

#[test]
fn default_capabilities_only_allow_event_listeners_and_required_window_controls() {
    let cap_path = manifest_dir().join("capabilities").join("default.json");
    let raw = fs::read_to_string(&cap_path).expect("读取 capabilities/default.json");
    let json: Value = serde_json::from_str(&raw).expect("解析 capabilities/default.json");

    let perms: HashSet<&str> = json["permissions"]
        .as_array()
        .expect("permissions 必须为数组")
        .iter()
        .map(|v| v.as_str().expect("权限必须逐项使用字符串标识符"))
        .collect();

    let required = [
        "core:event:allow-listen",
        "core:event:allow-unlisten",
        "core:window:allow-minimize",
        "core:window:allow-maximize",
        "core:window:allow-unmaximize",
        "core:window:allow-toggle-maximize",
        // 标题栏拖动区的双击由 Tauri 注入脚本单独调用，和最大化按钮的命令不同。
        "core:window:allow-internal-toggle-maximize",
        "core:window:allow-is-maximized",
        "core:window:allow-close",
        "core:window:allow-start-dragging",
        "core:window:allow-show",
        "core:window:allow-hide",
        "core:window:allow-set-focus",
    ];

    for perm in required {
        assert!(
            perms.contains(perm),
            "capabilities/default.json 缺少必需权限：{perm}"
        );
    }
    for forbidden in [
        "core:default",
        "core:event:default",
        "core:event:allow-emit",
        "core:event:allow-emit-to",
    ] {
        assert!(!perms.contains(forbidden), "禁止授予权限：{forbidden}");
    }
    assert_eq!(perms.len(), required.len(), "主窗口不应获得额外权限");
}

#[test]
fn native_dialog_filter_kinds_and_invalid_inputs_are_strictly_validated() {
    let import_kind =
        parse_file_dialog_filter_kind("importPackage").expect("解析 importPackage 应成功");
    assert_eq!(import_kind, FileDialogFilterKind::ImportPackage);
    assert_eq!(
        filter_specs_for_kind(import_kind),
        vec![
            DialogFilterSpec {
                name: "游戏压缩包或安装程序",
                pattern: "*.zip;*.7z;*.rar;*.iso;*.tar;*.001;*.exe;*.msi",
            },
            DialogFilterSpec {
                name: "所有文件",
                pattern: "*.*",
            },
        ]
    );

    let cover_kind = parse_file_dialog_filter_kind("coverImage").expect("解析 coverImage 应成功");
    assert_eq!(cover_kind, FileDialogFilterKind::CoverImage);
    assert_eq!(
        filter_specs_for_kind(cover_kind),
        vec![DialogFilterSpec {
            name: "封面海报图片",
            pattern: "*.png;*.jpg;*.jpeg;*.webp;*.bmp;*.gif;*.ico",
        }]
    );

    let runtime_kind =
        parse_file_dialog_filter_kind("runtimePackage").expect("解析 runtimePackage 应成功");
    assert_eq!(runtime_kind, FileDialogFilterKind::RuntimePackage);
    assert_eq!(
        filter_specs_for_kind(runtime_kind),
        vec![DialogFilterSpec {
            name: "官方运行库包",
            pattern: "*.zip;*.exe;*.msi",
        }]
    );

    // 非法过滤器枚举必须在打开任何 GUI 对话框前被拦截并返回清晰中文错误
    for invalid in ["", "unknown", "IMPORTPACKAGE", "allFiles", "executable"] {
        let err = parse_file_dialog_filter_kind(invalid).expect_err("非法类型必须报错");
        assert!(
            err.contains("不支持的文件选择过滤器类型"),
            "错误信息应包含清晰中文提示：{err}"
        );

        let blocking_err = pick_file_blocking(invalid, None, None, None)
            .expect_err("pick_file_blocking 必须提前拦截");
        assert!(blocking_err.contains("不支持的文件选择过滤器类型"));
    }

    // 持有 Owner 时，非法文本仍应在启动 STA 线程前被拦截。
    let file_err = pick_file_blocking("coverImage", None, Some("非法\0路径".to_string()), Some(1))
        .expect_err("包含 NUL 的路径必须在打开 GUI 前被拦截");
    assert!(file_err.contains("NUL"));

    let nul_folder_err = pick_folder_blocking(Some("非法\0标题".to_string()), None, Some(1))
        .expect_err("包含 NUL 的标题必须在打开 GUI 前被拦截");
    assert!(nul_folder_err.contains("NUL"));
}

#[test]
fn native_dialog_path_sanitization_and_cancelled_hresult_detection() {
    assert_eq!(
        sanitize_selected_dialog_path(r"\\?\E:\Games\StellaEcho\Game.exe")
            .expect("剥离普通盘符长路径前缀"),
        r"E:\Games\StellaEcho\Game.exe"
    );
    assert_eq!(
        sanitize_selected_dialog_path(r"\\?\UNC\NAS\GalShare\Archive.7z")
            .expect("还原 UNC 长路径前缀"),
        r"\\NAS\GalShare\Archive.7z"
    );
    assert_eq!(
        sanitize_selected_dialog_path("  C:\\IndieGames\\MistManor  ").expect("去除首尾空白"),
        r"C:\IndieGames\MistManor"
    );

    assert!(
        sanitize_selected_dialog_path("C:\\Games\\bad\0path.zip").is_err(),
        "包含 NUL 的路径必须被拒绝"
    );
    assert!(
        sanitize_selected_dialog_path("   ").is_err(),
        "纯空白路径必须被拒绝"
    );
    assert!(
        sanitize_selected_dialog_path(r"\\?\").is_err(),
        "仅含前缀的空路径必须被拒绝"
    );

    assert!(encode_wide_null("正常中文标题").unwrap().ends_with(&[0u16]));
    assert!(encode_wide_null("bad\0nul").is_err());

    // 验证初始目录存在性探测（使用 CARGO_MANIFEST_DIR 与不存在路径，绝不触碰 D:\GalVaultData）
    let existing = prepare_optional_default_dir(Some(env!("CARGO_MANIFEST_DIR")));
    assert!(existing.is_some(), "存在的目录应返回 Some");
    let missing = prepare_optional_default_dir(Some(r"C:\__galvault_nonexistent_dir_12345__"));
    assert!(missing.is_none(), "不存在的目录应安全回退为 None");

    // 验证 ERROR_CANCELLED (0x800704C7) 识别
    assert!(is_dialog_cancelled_hresult(HRESULT(0x8007_04C7_u32 as i32)));
    assert!(!is_dialog_cancelled_hresult(HRESULT(
        0x8000_4005_u32 as i32
    )));
}

#[test]
fn tray_close_interception_and_status_formatting_logic() {
    // 1. CloseRequested 防误关判定矩阵
    assert!(
        should_hide_to_tray_on_close(false, true),
        "未请求退出且有活跃沙盒会话时，必须拦截关闭并隐藏到托盘"
    );
    assert!(
        !should_hide_to_tray_on_close(false, false),
        "无活跃沙盒会话时，点击关闭应正常退出"
    );
    assert!(
        !should_hide_to_tray_on_close(true, true),
        "托盘菜单显式请求彻底退出时，即使有会话也不得阻止最终退出"
    );
    assert!(!should_hide_to_tray_on_close(true, false));

    // 2. 空闲状态文案与默认 Tooltip
    assert_eq!(
        format_tray_status_text(None, None),
        "沙盒状态：空闲待命（宿主机零执行）"
    );
    assert_eq!(format_tray_status_text(None, None), TRAY_STATUS_IDLE_TEXT);
    assert_eq!(format_tray_tooltip(None, None), TRAY_DEFAULT_TOOLTIP);

    // 3. 活跃会话状态（有游戏标题）
    let active = ActiveSessionInfo {
        recovery_candidate_ids: None,
        game_id: "gv-stella-echo".to_string(),
        sandbox_id: "sbx-001".to_string(),
        phase: "running".to_string(),
        started_at: "2026-11-27T07:50:00Z".to_string(),
        elapsed_seconds: 128,
        task_kind: None,
        task_title: None,
    };
    assert_eq!(
        format_tray_status_text(Some(&active), Some("星轨回响：白昼边境")),
        "沙盒运行中：星轨回响：白昼边境 (running)"
    );
    let running_tooltip = format_tray_tooltip(Some(&active), Some("星轨回响：白昼边境"));
    assert!(running_tooltip.starts_with(TRAY_DEFAULT_TOOLTIP));
    assert!(running_tooltip.contains("沙盒运行中：星轨回响：白昼边境 (running)"));

    // 4. 活跃会话状态（无标题或空白标题时优雅回退显示 GameID）
    assert_eq!(
        format_tray_status_text(Some(&active), None),
        "沙盒运行中：gv-stella-echo (running)"
    );
    assert_eq!(
        format_tray_status_text(Some(&active), Some("   ")),
        "沙盒运行中：gv-stella-echo (running)"
    );
}

#[test]
fn tauri_conf_v1_bundle_resources_and_simplified_chinese_installers() {
    let conf_path = manifest_dir().join("tauri.conf.json");
    let raw = fs::read_to_string(&conf_path).expect("读取 tauri.conf.json");
    let json: Value = serde_json::from_str(&raw).expect("解析 tauri.conf.json");

    assert_eq!(json["version"].as_str(), Some(env!("CARGO_PKG_VERSION")));
    assert!(
        json["build"]["beforeBuildCommand"]
            .as_str()
            .unwrap_or_default()
            .contains("prebuild-bundle.ps1"),
        "beforeBuildCommand 必须自动触发 prebuild-bundle.ps1 生成静态 guest-agent 并构建前端"
    );

    let bundle = &json["bundle"];
    assert_eq!(bundle["active"].as_bool(), Some(true));
    assert_eq!(
        bundle["resources"]["resources/galvault-guest-agent.exe"].as_str(),
        Some("resources/galvault-guest-agent.exe"),
        "bundle.resources 必须显式封装 resources/galvault-guest-agent.exe"
    );
    assert_eq!(
        bundle["copyright"].as_str(),
        Some("Copyright © 2026 GalVault. GNU GPL v3.0 only.")
    );
    for name in ["LICENSE", "LICENSE_EXCEPTION.md", "THIRD_PARTY_NOTICES.txt"] {
        let source = format!("../../../{name}");
        assert!(
            manifest_dir().join(&source).is_file(),
            "仓库根目录缺少许可文件 {name}"
        );
        assert_eq!(
            bundle["resources"][&source].as_str(),
            Some(name),
            "{name} 必须直接映射到安装根目录"
        );
    }
    assert_eq!(bundle["windows"]["wix"]["language"].as_str(), Some("zh-CN"));
    let nsis_langs = bundle["windows"]["nsis"]["languages"]
        .as_array()
        .expect("nsis.languages 必须为数组");
    assert!(
        nsis_langs.iter().any(|l| l.as_str() == Some("SimpChinese")),
        "NSIS 安装器必须启用简体中文界面"
    );
}

#[test]
fn arbitrary_install_dir_locates_and_syncs_guest_agent_to_vault_runtime_pack() {
    let temp_root = std::env::temp_dir().join(format!(
        "galvault-install-path-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let install_a = temp_root.join("CustomApps").join("GalVault_Sibling");
    let install_b = temp_root.join("Program Files").join("GalVault_Resources");
    let vault_root = temp_root.join("IsolatedVault");

    fs::create_dir_all(&install_a).unwrap();
    fs::create_dir_all(install_b.join("resources")).unwrap();

    // 场景 A：守护程序位于主程序同级目录
    let host_exe_a = install_a.join("galvault-host.exe");
    let agent_a = install_a.join("galvault-guest-agent.exe");
    fs::write(&host_exe_a, b"MZ-HOST-A").unwrap();
    let agent_v1 = common::guest_agent_pe_fixture(b"agent-v1");
    fs::write(&agent_a, &agent_v1).unwrap();

    let found_a = galvault_host::locate_bundled_guest_agent_from_exe(&host_exe_a)
        .expect("应从同级目录定位到 guest-agent");
    assert_eq!(found_a, agent_a);

    let vault = galvault_core::VaultLayout::new(&vault_root).unwrap();
    let synced_a =
        galvault_host::sync_bundled_guest_agent_from_install_dir(&host_exe_a, &vault).unwrap();
    assert_eq!(fs::read(&synced_a).unwrap(), agent_v1);

    // 场景 B：守护程序位于任意安装路径下的 resources/ 子目录（Tauri NSIS/MSI 标准布局），且体积更新时自动覆盖旧版
    let host_exe_b = install_b.join("galvault-host.exe");
    let agent_b = install_b.join("resources").join("galvault-guest-agent.exe");
    fs::write(&host_exe_b, b"MZ-HOST-B").unwrap();
    let agent_v2 = common::guest_agent_pe_fixture(b"agent-upgraded");
    fs::write(&agent_b, &agent_v2).unwrap();

    let found_b = galvault_host::locate_bundled_guest_agent_from_exe(&host_exe_b)
        .expect("应从 resources 子目录定位到 guest-agent");
    assert_eq!(found_b, agent_b);

    let synced_b =
        galvault_host::sync_bundled_guest_agent_from_install_dir(&host_exe_b, &vault).unwrap();
    assert_eq!(fs::read(&synced_b).unwrap(), agent_v2);

    // 无效内置文件不得覆盖已同步的守护程序。
    fs::write(&agent_b, b"MZ-DEV-PLACEHOLDER").unwrap();
    let error =
        galvault_host::sync_bundled_guest_agent_from_install_dir(&host_exe_b, &vault).unwrap_err();
    assert!(error.contains("占位文件"), "{error}");
    assert_eq!(fs::read(&synced_b).unwrap(), agent_v2);

    let _ = fs::remove_dir_all(&temp_root);
}
