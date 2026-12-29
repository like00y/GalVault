//! 与前端共用的 IPC 样例。只调用真实 DTO 的 serde 实现，不初始化宿主服务。

use galvault_core::{
    GameProfile, GameStorageMode, GpuMode, PlayStatus, RunDiagnosticsSummary, RunPhaseTimingsMs,
    RuntimeModuleId, RuntimeSetupDiagnostic, RuntimeSetupStatus, SecurityStatus,
};
use galvault_host::{
    ActiveSessionInfo, ApplyGamePatchRequest, ContinueIsolatedImportRequest,
    ExternalSaveTargetSlot, FinalizeIsolatedImportRequest, FinalizeIsolatedImportResult,
    ImportGameFolderRequest, IsolatedImportStagingResult, NestedRelayActionKind,
    RuntimeModuleStatus, RuntimeVerificationState, SandboxTaskKind, StageIsolatedImportRequest,
    UpdateGameProfileRequest, service::SafeHostDirectoryTarget,
};
use serde::Deserialize;
use serde_json::{Value, to_value};
use std::path::Path;

fn fixture(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/contracts")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn imports_distinguish_missing_modules_from_opt_out_and_old_profiles() {
    use RuntimeModuleId::{LavFilters, NotoCjkJpFonts, OpenAlSoft, VcRedistDx9};

    let data = fixture("import-policy.json");
    let recommended = [VcRedistDx9, LavFilters, NotoCjkJpFonts, OpenAlSoft];
    assert_eq!(data["legacyCpu"]["policy"]["gpuMode"], "cpu");
    for key in ["newImport", "legacyCpu"] {
        assert!(data[key]["policy"].get("enabledRuntimeModules").is_none());
        let req = ImportGameFolderRequest::deserialize(&data[key]).unwrap();
        assert_eq!(req.policy.enabled_runtime_modules, recommended);
        assert_eq!(req.policy.gpu_mode, GpuMode::SoftwareOnly);
        assert_eq!(to_value(req.policy).unwrap()["gpuMode"], "softwareOnly");
    }
    let empty = ImportGameFolderRequest::deserialize(&data["explicitEmpty"]).unwrap();
    assert!(empty.policy.enabled_runtime_modules.is_empty());
    let old = GameProfile::deserialize(&data["oldProfile"]).unwrap();
    assert!(old.policy.enabled_runtime_modules.is_empty());
    assert_eq!(old.policy.gpu_mode, GpuMode::SoftwareOnly);
}

#[test]
fn cleanup_warnings_are_optional_flat_and_keep_null_removal_success() {
    use galvault_host::{ImportGameFolderResult, RemoveGameResult};
    let data = fixture("import-policy.json");
    let mut imported = ImportGameFolderResult::deserialize(&data["oldProfile"]).unwrap();
    assert!(imported.cleanup_warning.is_none());
    let original = to_value(&imported.profile).unwrap();
    assert_eq!(to_value(&imported).unwrap(), original);
    let warning = Some("原目录未完全清理".to_string());
    imported.cleanup_warning = warning.clone();
    let mut wire = to_value(&imported).unwrap();
    assert_eq!(
        wire.as_object_mut()
            .unwrap()
            .remove("cleanupWarning")
            .unwrap(),
        "原目录未完全清理"
    );
    assert_eq!(wire, original);
    assert_eq!(to_value(None::<RemoveGameResult>).unwrap(), Value::Null);
    assert_eq!(
        to_value(RemoveGameResult {
            cleanup_warning: None
        })
        .unwrap(),
        serde_json::json!({})
    );
    assert_eq!(
        to_value(Some(RemoveGameResult {
            cleanup_warning: warning
        }))
        .unwrap(),
        serde_json::json!({"cleanupWarning":"原目录未完全清理"})
    );
}

#[test]
fn profile_updates_preserve_clear_or_set_notes_and_memory() {
    let data = fixture("profile-update.json");
    for (key, notes, memory) in [
        ("preserve", None, None),
        ("clear", Some(None), Some(None)),
        ("set", Some(Some("第二章".to_owned())), Some(Some(8192))),
    ] {
        let input = &data[key];
        let req = UpdateGameProfileRequest::deserialize(input).unwrap();
        assert_eq!(req.notes, notes);
        assert_eq!(req.policy.as_ref().unwrap().memory_mb, memory);
        // get 区分缺键与 JSON null，下标访问会将两者混为一谈。
        let encoded = to_value(req).unwrap();
        assert_eq!(encoded.get("notes"), input.get("notes"));
        assert_eq!(
            encoded["policy"].get("memoryMb"),
            input["policy"].get("memoryMb")
        );
    }
}

#[test]
fn tagged_storage_security_and_save_slots_match_their_wire_names() {
    use ExternalSaveTargetSlot as Slot;

    let data = fixture("tagged-enums.json");
    let modes = [
        GameStorageMode::ManagedInVault,
        GameStorageMode::ExternalReference {
            root_dir: r"C:\Contract\Demo".into(),
        },
    ];
    let statuses = [
        SecurityStatus::Clean,
        SecurityStatus::NetworkingEnabled,
        SecurityStatus::SuspiciousAlert { count: 1 },
    ];
    assert_eq!(to_value(&modes).unwrap(), data["storageModes"]);
    assert_eq!(to_value(&statuses).unwrap(), data["securityStatuses"]);
    assert_eq!(
        Vec::<GameStorageMode>::deserialize(&data["storageModes"]).unwrap(),
        modes
    );
    assert_eq!(
        Vec::<SecurityStatus>::deserialize(&data["securityStatuses"]).unwrap(),
        statuses
    );

    let slots = Vec::<Slot>::deserialize(&data["saveSlots"]).unwrap();
    assert!(matches!(slots.as_slice(), [
        Slot::AppDataRoaming, Slot::AppDataLocal, Slot::AppDataLocalLow, Slot::Documents,
        Slot::SavedGames, Slot::LocalSaveSubdir { relative_path }
    ] if relative_path == "Save"));
    assert_eq!(to_value(slots).unwrap(), data["saveSlots"]);
}

#[test]
fn safe_directory_targets_reject_extra_fields_even_on_global_targets() {
    use SafeHostDirectoryTarget as Target;

    let data = fixture("tagged-enums.json");
    let targets = Vec::<Target>::deserialize(&data["directoryTargets"]).unwrap();
    assert!(matches!(targets.as_slice(), [
        Target::VaultRoot {}, Target::RuntimePackDir {},
        Target::GameDir { game_id: a }, Target::GameSnapshotsDir { game_id: b },
        Target::GameScreenshotsDir { game_id: c }
    ] if a == "gv-stella-echo" && a == b && b == c));
    let invalid = data["invalidDirectoryTargets"].as_array().unwrap();
    assert_eq!(invalid.len(), 2);
    for target in invalid {
        let err = Target::deserialize(target).unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
    }
}

#[test]
fn staging_splits_text_or_accepts_a_list_while_patches_keep_raw_text() {
    let data = fixture("isolated-import-flatten.json");
    let text = StageIsolatedImportRequest::deserialize(&data["stageText"]).unwrap();
    let list = StageIsolatedImportRequest::deserialize(&data["stageList"]).unwrap();
    assert_eq!(text.source_path, r"C:\Contract\Demo-setup.exe");
    assert_eq!(text.installer_args, ["/S", r"/D=C:\Demo Game"]);
    assert_eq!(text, list);

    let patch = ApplyGamePatchRequest::deserialize(&data["patch"]).unwrap();
    assert_eq!(patch.game_id, "gv-stella-echo");
    assert_eq!(patch.patch_source_path, r"C:\Contract\Patch.exe");
    assert_eq!(
        patch.installer_args.as_deref(),
        Some(r#"/S /D="C:\Demo Game""#)
    );
    assert_eq!(patch.use_locale_emulator, Some(false));
    assert_eq!(patch.archive_password, None);
    let archive = ApplyGamePatchRequest::deserialize(&data["archivePatch"]).unwrap();
    assert_eq!(archive.archive_password.as_deref(), Some("demo"));
    assert_eq!(archive.installer_args, None);
    assert_eq!(archive.use_locale_emulator, None);
    let mut invalid = data["patch"].clone();
    invalid["installerArgs"] = data["stageList"]["installerArgs"].clone();
    assert!(ApplyGamePatchRequest::deserialize(&invalid).is_err());
}

#[test]
fn 接力请求保留密码空格并兼容两种安装参数写法() {
    let data = fixture("isolated-relay.json");
    let extract = ContinueIsolatedImportRequest::deserialize(&data["extract"]).unwrap();
    assert_eq!(extract.action_kind, NestedRelayActionKind::ExtractArchive);
    assert_eq!(extract.relative_path, r"内层\光盘.bak");
    assert_eq!(extract.password.as_deref(), Some(" 本层密码 "));
    assert!(extract.installer_args.is_empty());

    let text = ContinueIsolatedImportRequest::deserialize(&data["installText"]).unwrap();
    let list = ContinueIsolatedImportRequest::deserialize(&data["installList"]).unwrap();
    assert_eq!(text, list);
    assert_eq!(text.action_kind, NestedRelayActionKind::RunInstaller);
    assert_eq!(text.installer_args, ["/S", r"/D=C:\Demo Game"]);
    assert_eq!(to_value(text).unwrap(), data["installList"]);
}

#[test]
fn 暂存回执保留两类接力候选并兼容缺少接力字段的旧版() {
    let mut sample = fixture("isolated-relay.json")["result"].clone();
    let stage = IsolatedImportStagingResult::deserialize(&sample).unwrap();
    assert_eq!((stage.relay_depth, stage.max_relay_depth), (1, 5));
    let archive = &stage.nested_archive_candidates[0];
    assert_eq!(archive.kind, NestedRelayActionKind::ExtractArchive);
    assert!(archive.disguised_extension);
    assert_eq!(archive.embedded_offset, None);
    assert_eq!(archive.detected_format.as_deref(), Some("iso"));
    let installer = &stage.nested_installer_candidates[0];
    assert_eq!(installer.kind, NestedRelayActionKind::RunInstaller);
    assert_eq!(
        (installer.part_count, installer.size_bytes),
        (3, 262_144_000)
    );
    assert!(stage.staging_files.is_empty());
    // 旧样例不含手动列表。新回执固定输出数组，其余字段必须逐项保持原样。
    sample["stagingFiles"] = serde_json::json!([]);
    assert_eq!(to_value(&stage).unwrap(), sample);
    assert_eq!(
        IsolatedImportStagingResult::deserialize(&sample).unwrap(),
        stage
    );

    for key in [
        "stagingFiles",
        "nestedArchiveCandidates",
        "nestedInstallerCandidates",
        "relayDepth",
        "maxRelayDepth",
    ] {
        sample.as_object_mut().unwrap().remove(key);
    }
    let old = IsolatedImportStagingResult::deserialize(&sample).unwrap();
    assert!(old.staging_files.is_empty());
    assert!(old.nested_archive_candidates.is_empty());
    assert!(old.nested_installer_candidates.is_empty());
    assert_eq!((old.relay_depth, old.max_relay_depth), (0, 5));
}

#[test]
fn finalized_profile_and_source_deletion_result_share_one_object() {
    let data = fixture("isolated-import-flatten.json");
    let req = FinalizeIsolatedImportRequest::deserialize(&data["finalize"]).unwrap();
    assert!(req.delete_original_source);
    let result = FinalizeIsolatedImportResult {
        profile: GameProfile {
            game_id: "gv-demo".into(),
            serial_code: "GV-005".into(),
            title: req.title,
            storage_mode: GameStorageMode::ManagedInVault,
            exe_relative_path: req.exe_relative_path,
            cover_image_path: None,
            icon_png_base64: None,
            theme_color_hex: None,
            tags: vec![],
            is_favorite: false,
            policy: req.policy,
            detected_rtp: None,
            total_play_seconds: 0,
            last_played_at: None,
            created_at: "2026-01-01T00:00:00Z".into(),
            security_status: SecurityStatus::Clean,
            play_status: PlayStatus::Unplayed,
            notes: None,
            detected_engine: None,
        },
        source_deleted: false,
        source_delete_warning: Some("原包被占用".into()),
    };
    assert_eq!(to_value(result).unwrap(), data["result"]);
}

#[test]
fn stopping_session_omits_absent_task_fields_and_patch_includes_them() {
    let data = fixture("session-diagnostics-runtime.json");
    let stopping = ActiveSessionInfo {
        recovery_candidate_ids: None,
        game_id: "gv-stella-echo".into(),
        sandbox_id: "sandbox-a".into(),
        phase: "stopping".into(),
        started_at: "2026-01-01T00:00:00Z".into(),
        elapsed_seconds: 12,
        task_kind: None,
        task_title: None,
    };
    assert_eq!(to_value(&stopping).unwrap(), data["stopping"]);
    let mut pending = stopping.clone();
    pending.recovery_candidate_ids = Some(vec!["待确认".into()]);
    assert_eq!(
        to_value(pending).unwrap()["recoveryCandidateIds"][0],
        "待确认"
    );
    let patch = ActiveSessionInfo {
        sandbox_id: "sandbox-b".into(),
        phase: "running".into(),
        elapsed_seconds: 0,
        task_kind: Some(SandboxTaskKind::PatchGame),
        task_title: Some("隔离打补丁".into()),
        ..stopping
    };
    assert_eq!(to_value(patch).unwrap(), data["patchSession"]);
}

#[test]
fn diagnostics_omit_empty_results_but_keep_zero_counts_timings_and_exit_code() {
    let data = fixture("session-diagnostics-runtime.json");
    let empty = RunDiagnosticsSummary::deserialize(&data["emptyResultsInput"]).unwrap();
    assert_eq!(empty, RunDiagnosticsSummary::default());
    assert_eq!(to_value(empty).unwrap(), data["minimalDiagnostics"]);

    let report = RunDiagnosticsSummary {
        pe_arch: Some("x64".into()),
        runtime_results: vec![RuntimeSetupDiagnostic {
            component: Some(RuntimeModuleId::LavFilters),
            status: Some(RuntimeSetupStatus::Skipped),
            ..Default::default()
        }],
        le_status: Some("disabled".into()),
        exit_code: Some(0),
        phase_timings_ms: RunPhaseTimingsMs {
            game_run_ms: 15,
            total_ms: 15,
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(to_value(report).unwrap(), data["diagnosticsWithExit"]);
}

#[test]
fn runtime_keeps_manifest_and_local_digests_independent() {
    let data = fixture("session-diagnostics-runtime.json");
    let status = RuntimeModuleStatus {
        module_id: RuntimeModuleId::LavFilters,
        display_name: "LAV Filters".into(),
        description: "解码器".into(),
        subdir_name: "lav_filters".into(),
        installed: true,
        version: "0.79.2".into(),
        official_source_url: "https://github.com/Nevcairiel/LAVFilters/releases/tag/0.79.2".into(),
        manifest_expected_sha256: Some("a".repeat(64)),
        installed_source_sha256: Some("b".repeat(64)),
        requires_manual_import: false,
        installed_bytes: 1024,
        verification_state: RuntimeVerificationState::Corrupted,
        needs_dual_arch_upgrade: false,
    };
    assert_eq!(to_value(&status).unwrap(), data["runtime"]);
    let local_only = RuntimeModuleStatus {
        manifest_expected_sha256: None,
        ..status
    };
    let encoded = to_value(local_only).unwrap();
    assert_eq!(encoded.get("manifestExpectedSha256"), Some(&Value::Null));
    assert_eq!(
        encoded["installedSourceSha256"],
        data["runtime"]["installedSourceSha256"]
    );
}
