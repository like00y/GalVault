use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use galvault_core::{
    CoreError, EngineDetectionResult, GameEngineKind, RtpKind, RuntimeModuleId, detect_game_engine,
    detect_game_engine_for_exe, validate_memory_mb,
};

use GameEngineKind::*;
use RuntimeModuleId::{LavFilters, NotoCjkJpFonts, VcRedistDx9};

const BASIC: &[RuntimeModuleId] = &[VcRedistDx9];
const JP: &[RuntimeModuleId] = &[VcRedistDx9, LavFilters, NotoCjkJpFonts];

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "galvault-engine-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn put(&self, relative: &str, bytes: &[u8]) {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn touch(&self, files: &[&str]) {
        for file in files {
            self.put(file, b"");
        }
    }

    fn detect(&self) -> Option<EngineDetectionResult> {
        detect_game_engine(&self.0).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

macro_rules! engine_fixture {
    ($test:ident, $engine:expr, $files:expr, $locale:expr, $memory:expr, $runtimes:expr) => {
        #[test]
        fn $test() {
            let fixture = Fixture::new();
            fixture.touch($files);
            let result = fixture.detect().unwrap();
            assert_eq!(result.engine, $engine);
            assert_eq!(result.recommend_locale_emulator, $locale);
            assert_eq!(result.recommended_memory_mb, $memory);
            validate_memory_mb(result.recommended_memory_mb).unwrap();
            assert_eq!(result.recommended_runtimes, $runtimes);
            assert!(result.recommended_launch_args.is_empty());
            assert!(!result.display_name.is_empty());
            assert!(result.hints.iter().any(|hint| !hint.is_empty()));
            assert!((1..=8).contains(&result.matched_signals.len()));
            for signal in result.matched_signals {
                assert!(Path::new(&signal).is_relative());
                assert!(fixture.0.join(signal).exists());
            }
        }
    };
}

engine_fixture!(
    kirikiri_recipe,
    Kirikiri,
    &["voice.XP3", "plugin/movie.dll"],
    true,
    None,
    JP
);
engine_fixture!(
    bgi_recipe,
    BgiEthornell,
    &["BGI.gdb", "efdata.arc"],
    true,
    None,
    JP
);
engine_fixture!(artemis_recipe, Artemis, &["volume.PFS.000"], true, None, JP);
engine_fixture!(yuris_recipe, YuRis, &["pac/YSBIN.YPF"], true, None, JP);
engine_fixture!(
    renpy_recipe,
    RenPy,
    &["renpy/common/ui.rpy", "game/scripts.rpa"],
    false,
    None,
    BASIC
);
engine_fixture!(
    tyrano_recipe,
    TyranoScript,
    &[
        "tyrano/plugins/ui.js",
        "data/scenario/scene.ks",
        "data/system/Config.tjs"
    ],
    false,
    None,
    BASIC
);
engine_fixture!(
    unity_recipe,
    Unity,
    &["Novel_Data/Managed/engine.dll"],
    false,
    Some(8192),
    BASIC
);
engine_fixture!(
    godot_recipe,
    Godot,
    &["visual_novel.pck", "override.cfg"],
    false,
    Some(6144),
    BASIC
);
engine_fixture!(
    mv_mz_recipe,
    RpgMakerMvMz,
    &["www/js/RPG_CORE.js"],
    false,
    None,
    BASIC
);
engine_fixture!(
    legacy_recipe,
    RpgMakerLegacy,
    &["Game.rgssad"],
    true,
    None,
    &[
        VcRedistDx9,
        LavFilters,
        NotoCjkJpFonts,
        RuntimeModuleId::RpgMakerXpRtp
    ]
);
engine_fixture!(
    wolf_recipe,
    WolfRpg,
    &["Data/BasicData/SysDatabase.dat"],
    true,
    None,
    JP
);
engine_fixture!(
    game_maker_recipe,
    GameMaker,
    &["audiogroup1.dat", "options.ini"],
    false,
    None,
    BASIC
);

fn assert_rtp(fixture: &Fixture, kind: RtpKind, module: Option<RuntimeModuleId>) {
    let result = fixture.detect().unwrap();
    assert_eq!(result.engine, RpgMakerLegacy);
    assert_eq!(result.recommended_rtp, Some(kind));
    assert_eq!(
        result.recommended_runtimes,
        JP.iter().copied().chain(module).collect::<Vec<_>>()
    );
}

#[test]
fn legacy_xp_uses_library_declaration() {
    let fixture = Fixture::new();
    fixture.put(
        "Game.INI",
        b"[Game]\r\nLibrary='System\\RGSS104J.dll' ; library\r\nTitle=\x83\x65\x83\x58\x83\x67\r\n",
    );
    assert_rtp(
        &fixture,
        RtpKind::RpgMakerXp,
        Some(RuntimeModuleId::RpgMakerXpRtp),
    );
}

#[test]
fn legacy_vx_uses_rgss2_dll() {
    let fixture = Fixture::new();
    fixture.touch(&["System/RGSS202J.dll"]);
    assert_rtp(
        &fixture,
        RtpKind::RpgMakerVx,
        Some(RuntimeModuleId::RpgMakerVxRtp),
    );
}

#[test]
fn legacy_vx_ace_uses_rgss3_archive() {
    let fixture = Fixture::new();
    fixture.touch(&["Game.rgss3a"]);
    assert_rtp(
        &fixture,
        RtpKind::RpgMakerVxAce,
        Some(RuntimeModuleId::RpgMakerVxAceRtp),
    );
}

#[test]
fn legacy_2000_uses_ini_alongside_player_and_database() {
    let fixture = Fixture::new();
    fixture.touch(&["RPG_RT.exe", "RPG_RT.ldb"]);
    fixture.put("RPG_RT.ini", b"[RPG_RT]\r\nEngine=RPG Maker 2000\r\n");
    assert_rtp(&fixture, RtpKind::RpgMaker2000, None);
}

#[test]
fn legacy_2003_uses_utf16_ini_alongside_player_and_database() {
    let fixture = Fixture::new();
    fixture.touch(&["RPG_RT.exe", "RPG_RT.ldb"]);
    let bytes = [0xff, 0xfe]
        .into_iter()
        .chain(
            "[RPG_RT]\r\nEngine=RPG Maker 2003\r\n"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        )
        .collect::<Vec<_>>();
    fixture.put("RPG_RT.ini", &bytes);
    assert_rtp(&fixture, RtpKind::RpgMaker2003, None);
}

#[test]
fn legacy_shared_player_and_database_leave_rtp_undetermined() {
    let fixture = Fixture::new();
    fixture.touch(&["RPG_RT.exe", "RPG_RT.ldb"]);
    fixture.put("RPG_RT.ini", b"[RPG_RT]\r\nGameTitle=Summer 2003\r\n");
    let result = fixture.detect().unwrap();
    assert_eq!(result.engine, RpgMakerLegacy);
    assert_eq!(result.recommended_rtp, None);
    assert_eq!(result.recommended_runtimes, JP);
    assert_eq!(result.matched_signals, ["RPG_RT.exe", "RPG_RT.ldb"]);
}

#[test]
fn shared_wrappers_do_not_decide_between_tyrano_and_rpg_maker() {
    let mv = Fixture::new();
    let tyrano = Fixture::new();
    let mz = Fixture::new();
    for fixture in [&mv, &tyrano, &mz] {
        fixture.touch(&[
            "nw.exe",
            "package.json",
            "www/data/System.json",
            "www/js/vendor.js",
        ]);
    }
    tyrano.touch(&["www/tyrano/tyrano.js", "www/data/scenario/first.ks"]);
    mz.touch(&["js/rmmz_objects.js", "data/System.json"]);
    assert_eq!(mv.detect().unwrap().engine, RpgMakerMvMz);
    assert_eq!(tyrano.detect().unwrap().engine, TyranoScript);
    assert_eq!(
        mz.detect().unwrap().matched_signals,
        ["data/System.json", "js/rmmz_objects.js"]
    );
}

#[test]
fn electron_needs_a_payload_and_corresponding_runtime_evidence() {
    let args = [
        "--no-sandbox",
        "--in-process-gpu",
        "--use-gl=angle",
        "--use-angle=d3d11",
        "--ignore-gpu-blocklist",
    ];
    for files in [
        &[
            "resources/app.asar",
            "LICENSE.electron.txt",
            "libEGL.dll",
            "libGLESv2.dll",
            "chrome_100_percent.pak",
        ][..],
        &[
            "resources/default_app.asar",
            "icudtl.dat",
            "libEGL.dll",
            "libGLESv2.dll",
        ],
        &[
            "Resources/ELECTRON.asar",
            "chrome_100_percent.pak",
            "icudtl.dat",
        ],
        &["resources/app/package.json", "LICENSE.electron.txt"],
    ] {
        let fixture = Fixture::new();
        fixture.touch(files);
        let result = fixture.detect().unwrap();
        assert_eq!(result.engine, Electron);
        assert_eq!(result.display_name, "Electron (Chromium)");
        assert_eq!(result.recommended_memory_mb, Some(8192));
        assert!(result.recommended_runtimes.is_empty());
        assert!(!result.recommend_locale_emulator);
        assert_eq!(result.recommended_rtp, None);
        assert_eq!(result.recommended_launch_args, args);
        assert!(!result.hints.is_empty());
        assert_eq!(result.matched_signals[0], files[0]);
        assert!(result.matched_signals.len() >= 2);
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["engine"], "electron");
        assert_eq!(json["recommendedLaunchArgs"], serde_json::json!(args));
        assert_eq!(
            serde_json::from_value::<EngineDetectionResult>(json).unwrap(),
            result
        );
    }
}

#[test]
fn electron_rejects_nwjs_and_incomplete_or_unrelated_signals() {
    for marker in [
        "nw.exe",
        "NW.DLL",
        "nw_elf.dll",
        "nw_100_percent.pak",
        "nw_200_percent.pak",
    ] {
        let fixture = Fixture::new();
        fixture.touch(&[
            marker,
            "resources/app.asar",
            "libEGL.dll",
            "libGLESv2.dll",
            "chrome_100_percent.pak",
            "LICENSE.electron.txt",
        ]);
        assert!(fixture.detect().is_none(), "{marker}");
    }
    for files in [
        &["resources/app.asar"][..],
        &["resources/app.asar", "libEGL.dll", "chrome_100_percent.pak"],
        &["resources/app/package.json", "libEGL.dll", "libGLESv2.dll"],
        &["resources/app.asar", "other/LICENSE.electron.txt"],
        &[
            "libEGL.dll",
            "libGLESv2.dll",
            "chrome_100_percent.pak",
            "icudtl.dat",
        ],
    ] {
        let fixture = Fixture::new();
        fixture.touch(files);
        assert!(fixture.detect().is_none(), "{files:?}");
    }
}

#[test]
fn selected_deep_nwjs_blocks_electron_updater_and_preserves_dedicated_engine() {
    let fixture = Fixture::new();
    fixture.touch(&[
        "Updater/resources/app.asar",
        "Updater/LICENSE.electron.txt",
        "Disc/Game/bin/Game.exe",
        "Disc/Game/nw.dll",
    ]);
    let selected =
        || detect_game_engine_for_exe(&fixture.0, Some(r"Disc\Game\bin\Game.exe")).unwrap();
    assert!(selected().is_none());
    fixture.touch(&["Disc/Game/www/js/rmmz_core.js"]);
    let result = selected().unwrap();
    assert_eq!(result.engine, RpgMakerMvMz);
    assert_eq!(result.matched_signals, ["Disc/Game/www/js/rmmz_core.js"]);
}

#[test]
fn selected_deep_electron_uses_its_own_payload_and_rejects_unsafe_paths() {
    let fixture = Fixture::new();
    fixture.touch(&[
        "nw.dll",
        "Updater/resources/app.asar",
        "Updater/LICENSE.electron.txt",
        "A/B/C/Game.exe",
        "A/B/C/resources/app.asar",
        "A/B/C/LICENSE.electron.txt",
    ]);
    let result = detect_game_engine_for_exe(&fixture.0, Some("A/B/C/Game.exe"))
        .unwrap()
        .unwrap();
    assert_eq!(result.engine, Electron);
    assert!(
        result
            .matched_signals
            .iter()
            .all(|s| s.starts_with("A/B/C/"))
    );
    assert!(detect_game_engine_for_exe(&fixture.0, Some("../Game.exe")).is_err());
}

#[test]
fn root_nwjs_suppresses_an_electron_updater() {
    let fixture = Fixture::new();
    fixture.touch(&[
        "nw.exe",
        "nw.dll",
        "updater/resources/app.asar",
        "updater/LICENSE.electron.txt",
        "updater/libEGL.dll",
        "updater/libGLESv2.dll",
    ]);
    assert!(fixture.detect().is_none());
}

#[test]
fn root_nwjs_keeps_dedicated_rpg_maker_detection() {
    let fixture = Fixture::new();
    fixture.touch(&["nw.exe", "js/rmmz_core.js", "data/System.json"]);
    assert_eq!(fixture.detect().unwrap().engine, RpgMakerMvMz);
}

#[test]
fn dedicated_engines_outrank_electron_even_in_nested_directories() {
    for (engine, markers) in [
        (RpgMakerMvMz, &["www/js/rpg_core.js"][..]),
        (RpgMakerMvMz, &["js/rmmz_core.js"]),
        (TyranoScript, &["www/tyrano/tyrano.js"]),
        (Unity, &["bin/UnityPlayer.dll"]),
        (Godot, &["game.pck", "project.godot"]),
        (RenPy, &["game/renpy/common.py"]),
        (Kirikiri, &["game/voice.xp3"]),
    ] {
        let fixture = Fixture::new();
        fixture.touch(&["resources/app.asar", "LICENSE.electron.txt"]);
        fixture.touch(markers);
        let result = fixture.detect().unwrap();
        assert_eq!(result.engine, engine);
        assert!(result.recommended_launch_args.is_empty());
    }
}

#[test]
fn unpacked_electron_game_keeps_its_dedicated_engine() {
    for (engine, payload, marker) in [
        (
            RpgMakerMvMz,
            "resources/app/package.json",
            "resources/app/js/rmmz_core.js",
        ),
        (
            RpgMakerMvMz,
            "resources/app.asar",
            "resources/app.asar.unpacked/www/js/rpg_core.js",
        ),
        (
            TyranoScript,
            "resources/app/package.json",
            "resources/app/www/tyrano/tyrano.js",
        ),
    ] {
        let fixture = Fixture::new();
        fixture.touch(&["LICENSE.electron.txt", payload, marker]);
        let result = fixture.detect().unwrap();
        assert_eq!(result.engine, engine);
        assert_eq!(result.matched_signals, [marker]);
        assert!(result.recommended_launch_args.is_empty());
    }
}

#[test]
fn kirikiri_config_with_scenario_requires_tyrano_specific_markers_for_tyrano_match() {
    let kirikiri = Fixture::new();
    let tyrano = Fixture::new();
    for fixture in [&kirikiri, &tyrano] {
        fixture.touch(&[
            "index.html",
            "data/system/Config.tjs",
            "data/scenario/first.ks",
        ]);
    }
    let found = kirikiri.detect().unwrap();
    assert_eq!(found.engine, Kirikiri);
    assert_eq!(
        found.matched_signals,
        ["data/system/Config.tjs", "data/scenario"]
    );
    tyrano.touch(&["tyrano/plugins/ui.js"]);
    assert_eq!(tyrano.detect().unwrap().engine, TyranoScript);
    tyrano.touch(&["tyrano/tyrano.js"]);
    assert_eq!(
        tyrano.detect().unwrap().matched_signals,
        ["tyrano/tyrano.js"]
    );

    for marker in ["voice.XP3", "krkrz.exe"] {
        let fixture = Fixture::new();
        fixture.touch(&["data/system/Config.tjs", marker]);
        let found = fixture.detect().unwrap();
        assert_eq!(found.engine, Kirikiri);
        assert_eq!(found.matched_signals, ["data/system/Config.tjs", marker]);
    }
}

#[test]
fn empty_and_unrelated_directories_have_no_match() {
    let fixture = Fixture::new();
    assert!(fixture.detect().is_none());
    fixture.touch(&[
        "launcher.exe",
        "package.json",
        "nw.exe",
        "resources/app.asar",
        "audiogroup1.dat",
        "generic.arc",
        "Game.ini",
        "RPG_RT.exe",
    ]);
    assert!(fixture.detect().is_none());
}

#[test]
fn path_must_be_an_existing_directory() {
    let fixture = Fixture::new();
    fixture.touch(&["readme.txt"]);
    assert!(matches!(
        detect_game_engine(&fixture.0.join("readme.txt")),
        Err(CoreError::InvalidArgument {
            field: "game_dir",
            ..
        })
    ));
    assert!(matches!(
        detect_game_engine(&fixture.0.join("missing")),
        Err(CoreError::Io { .. })
    ));
}

#[test]
fn scan_stops_at_three_path_components() {
    let fixture = Fixture::new();
    fixture.touch(&[
        "wrapper/www/js/rmmz_core.js",
        "sub/a/b/data.win",
        "resources/app/package.json",
        "resources/app/js/rmmz_core.js",
    ]);
    assert!(fixture.detect().is_none());
    fixture.touch(&["www/js/rmmz_core.js"]);
    assert_eq!(
        fixture.detect().unwrap().matched_signals,
        ["www/js/rmmz_core.js"]
    );
}

#[test]
fn entry_limit_discards_an_incomplete_directory() {
    let fixture = Fixture::new();
    fixture.touch(&["UnityPlayer.dll"]);
    let crowded = fixture.0.join("crowded");
    fs::create_dir(&crowded).unwrap();
    for i in 0..4000 {
        File::create(crowded.join(format!("noise-{i:04}.txt"))).unwrap();
    }
    fixture.touch(&["crowded/GDPC.pck", "crowded/override.cfg"]);
    assert_eq!(fixture.detect().unwrap().engine, Unity);
    assert!(detect_game_engine(&crowded).unwrap().is_none());
}

#[test]
fn pck_uses_only_the_four_byte_header() {
    let fixture = Fixture::new();
    let mut pack = File::create(fixture.0.join("content.pck")).unwrap();
    pack.set_len(1024 * 1024).unwrap();
    pack.write_all(b"junkGDPC").unwrap();
    drop(pack);
    assert!(fixture.detect().is_none());
    let mut pack = fs::OpenOptions::new()
        .write(true)
        .open(fixture.0.join("content.pck"))
        .unwrap();
    pack.write_all(b"GDPC").unwrap();
    drop(pack);
    assert_eq!(fixture.detect().unwrap().matched_signals, ["content.pck"]);
}

#[test]
fn oversized_ini_is_ignored_even_with_valid_library_in_prefix() {
    let fixture = Fixture::new();
    fixture.put("Game.ini", b"[Game]\r\nLibrary=RGSS104J.dll\r\n");
    fs::OpenOptions::new()
        .write(true)
        .open(fixture.0.join("Game.ini"))
        .unwrap()
        .set_len(1024 * 1024)
        .unwrap();
    assert!(fixture.detect().is_none());
}

#[test]
fn ranking_prefers_specific_evidence_then_stable_directory_order() {
    let first = Fixture::new();
    let second = Fixture::new();
    first.touch(&[
        "z/UnityPlayer.dll",
        "a/js/rmmz_core.js",
        "b/UnityPlayer.dll",
        "patch.xp3",
    ]);
    second.touch(&[
        "patch.xp3",
        "b/UnityPlayer.dll",
        "a/js/rmmz_core.js",
        "z/UnityPlayer.dll",
    ]);
    let result = first.detect().unwrap();
    assert_eq!(result.engine, RpgMakerMvMz);
    assert_eq!(result.matched_signals, ["a/js/rmmz_core.js"]);
    assert_eq!(second.detect().unwrap(), result);
    first.touch(&["UnityPlayer.dll"]);
    assert_eq!(first.detect().unwrap().matched_signals, ["UnityPlayer.dll"]);
}

#[cfg(any(windows, unix))]
#[test]
fn reparse_subdirectory_and_root_are_rejected() {
    let fixture = Fixture::new();
    let outside = Fixture::new();
    outside.touch(&["wrapped/UnityPlayer.dll", "GameAssembly.dll"]);
    let link = fixture.0.join("linked");
    #[cfg(windows)]
    {
        let output = std::process::Command::new("cmd")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&link)
            .arg(&outside.0)
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output);
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside.0, &link).unwrap();

    assert!(fixture.detect().is_none());
    assert!(matches!(
        detect_game_engine(&link),
        Err(CoreError::ReparsePointDetected { .. })
    ));
    assert!(matches!(
        detect_game_engine(&link.join("wrapped")),
        Err(CoreError::ReparsePointDetected { .. })
    ));
}

#[cfg(unix)]
#[test]
fn reparse_file_is_neither_read_nor_used_as_a_signal() {
    let fixture = Fixture::new();
    let outside = Fixture::new();
    outside.put("external", b"GDPC");
    std::os::unix::fs::symlink(outside.0.join("external"), fixture.0.join("linked.pck")).unwrap();
    assert!(fixture.detect().is_none());
}

#[test]
fn result_round_trips_with_camel_case_contract() {
    let fixture = Fixture::new();
    fixture.touch(&["Game.rgss2a"]);
    let result = fixture.detect().unwrap();
    let json = serde_json::to_value(&result).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "engine": "rpgMakerLegacy",
            "displayName": result.display_name,
            "recommendedRuntimes": ["vcRedistDx9", "lavFilters", "notoCjkJpFonts", "rpgMakerVxRtp"],
            "recommendLocaleEmulator": true,
            "recommendedMemoryMb": null,
            "recommendedRtp": "rpgMakerVx",
            "recommendedLaunchArgs": [],
            "hints": result.hints,
            "matchedSignals": ["Game.rgss2a"]
        })
    );
    let mut legacy = json.clone();
    legacy
        .as_object_mut()
        .unwrap()
        .remove("recommendedLaunchArgs");
    for value in [json, legacy] {
        assert_eq!(
            serde_json::from_value::<EngineDetectionResult>(value).unwrap(),
            result
        );
    }
}
