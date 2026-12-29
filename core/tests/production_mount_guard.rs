//! 生产构建视图集成测试：
//! 验证默认（未启用 `test-isolation-paths` feature）编译的 `galvault-core` 彻底关闭
//! `%TEMP%` 与 `target/test-vault-*` 测试隔离路径豁免，严禁挂载 `C:\Users` 下任何目录。

use std::path::PathBuf;

use galvault_core::{
    CoreError, GameProfile, GameStorageMode, ISOLATED_TEST_PATH_EXEMPTION_ENABLED,
    MappedFolderSpec, SANDBOX_GAME_DIR, SandboxPolicy, SandboxStartConfig, SecurityStatus,
    VaultLayout, validate_mapped_folder,
};

fn sample_profile(game_id: &str) -> GameProfile {
    GameProfile {
        game_id: game_id.to_string(),
        serial_code: "GV-PROD-01".to_string(),
        title: "Production Guard Test".to_string(),
        storage_mode: GameStorageMode::ManagedInVault,
        exe_relative_path: "Game.exe".to_string(),
        cover_image_path: None,
        icon_png_base64: None,
        theme_color_hex: None,
        tags: Vec::new(),
        is_favorite: false,
        policy: SandboxPolicy::default(),
        detected_rtp: None,
        play_status: Default::default(),
        notes: None,
        detected_engine: None,
        total_play_seconds: 0,
        last_played_at: None,
        created_at: "2026-11-29T00:00:00Z".to_string(),
        security_status: SecurityStatus::Clean,
    }
}

#[test]
fn production_build_disables_isolated_test_subdir_exemption() {
    if ISOLATED_TEST_PATH_EXEMPTION_ENABLED {
        // 仅当显式以 `--features test-isolation-paths` 运行时跳过生产禁用断言
        return;
    }

    for forbidden_in_prod in [
        r"C:\Users\__GalVaultTestUser\AppData\Local\Temp\galvault-e2e-test\vault\Games\demo_game",
        r"C:\Users\__GalVaultTestUser\projects\workspace\target\test-vault-01\Games\demo_game",
        r"C:\Users\__GalVaultTestUser\Desktop\MyGame",
    ] {
        let err = validate_mapped_folder(&MappedFolderSpec {
            host_folder: PathBuf::from(forbidden_in_prod),
            sandbox_folder: SANDBOX_GAME_DIR.to_string(),
            read_only: true,
        });
        assert!(
            matches!(err, Err(CoreError::ForbiddenMount { .. })),
            "生产构建必须彻底禁用测试路径豁免并拒绝挂载 {forbidden_in_prod}，实际结果: {err:?}"
        );
    }

    // 通过 SandboxStartConfig::for_game_session 构造的 C:\Users 测试仓同样必须被拦截
    let temp_vault =
        VaultLayout::new(r"C:\Users\__GalVaultTestUser\AppData\Local\Temp\galvault-e2e-test\vault")
            .unwrap();
    let profile = sample_profile("demo_game");
    let cfg_err = SandboxStartConfig::for_game_session(&temp_vault, &profile);
    assert!(
        matches!(cfg_err, Err(CoreError::ForbiddenMount { .. })),
        "生产构建下 for_game_session 必须拒绝位于 C:\\Users 下的测试仓: {cfg_err:?}"
    );

    // 非 Users 目录下的标准数据盘 Vault 依然正常放行
    let prod_vault = VaultLayout::new(r"C:\__GalVaultTestFixtures\GalVaultData").unwrap();
    let prod_cfg = SandboxStartConfig::for_game_session(&prod_vault, &profile);
    assert!(
        prod_cfg.is_ok(),
        "标准数据盘 Vault 的单游戏会话配置应正常通过: {prod_cfg:?}"
    );
}

#[test]
fn host_screenshot_archive_is_rejected_as_a_sandbox_mount() {
    let vault = VaultLayout::new(r"C:\__GalVaultTestFixtures\GalVaultData").unwrap();
    for host_folder in [
        vault.screenshots_root(),
        vault.screenshots_root().join("demo").join("nested"),
    ] {
        let err = validate_mapped_folder(&MappedFolderSpec {
            host_folder,
            sandbox_folder: SANDBOX_GAME_DIR.to_string(),
            read_only: true,
        })
        .unwrap_err();
        assert!(
            matches!(err, CoreError::ForbiddenMount { reason, .. } if reason.contains("截图仓"))
        );
    }
    validate_mapped_folder(&MappedFolderSpec {
        host_folder: vault.profile_screenshots_dir("demo").unwrap(),
        sandbox_folder: SANDBOX_GAME_DIR.to_string(),
        read_only: false,
    })
    .unwrap();
}
