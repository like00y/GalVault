//! 游戏引擎的离线静态特征识别与沙盒环境推荐。

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::model::{GameEngineKind, RtpKind, RuntimeModuleId};
use crate::path_guard::{
    ensure_no_reparse_points_in_path, ensure_no_reparse_points_under_root, is_reparse_point_meta,
    validate_safe_relative_path,
};

const MAX_SCAN_DEPTH: usize = 3;
const MAX_SCAN_ENTRIES: usize = 4000;
const MAX_INI_BYTES: u64 = 16 * 1024;
const MAX_MATCHED_SIGNALS: usize = 8;

/// 静态识别结果及导入向导可使用的沙盒环境建议。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineDetectionResult {
    pub engine: GameEngineKind,
    pub display_name: String,
    pub recommended_runtimes: Vec<RuntimeModuleId>,
    pub recommend_locale_emulator: bool,
    pub recommended_memory_mb: Option<u32>,
    /// 识别出的 RTP 代际，供缺少素材时按需选用。
    pub recommended_rtp: Option<RtpKind>,
    #[serde(default)]
    pub recommended_launch_args: Vec<String>,
    pub hints: Vec<String>,
    pub matched_signals: Vec<String>,
}

/// 只读检查本地游戏目录。普通目录最多检查三层，已确认的 Electron 解包目录可从载荷根再查三层。
/// 两次扫描共用 4000 个条目的总预算。
/// 用尽条目预算时，仅使用此前完整枚举的目录。
/// 专属结构、文件头和配置声明优先于专属名称和归档扩展名，通用外壳仅作兜底。
/// 同等置信度优先选择较浅的目录，同层按目录名和固定规则顺序决胜。
pub fn detect_game_engine(game_dir: &Path) -> CoreResult<Option<EngineDetectionResult>> {
    detect_game_engine_for_exe(game_dir, None)
}

/// 入口确定后，先从其所在目录和紧邻的上层查找，再回退至游戏根目录。
/// 所有扫描共用条目预算，回执中的特征路径始终相对游戏根目录。
pub fn detect_game_engine_for_exe(
    game_dir: &Path,
    exe_relative: Option<&str>,
) -> CoreResult<Option<EngineDetectionResult>> {
    let root = std::path::absolute(game_dir)
        .map_err(|err| CoreError::io(format!("解析游戏目录 {:?}", game_dir), err))?;
    ensure_no_reparse_points_in_path(&root)?;
    let meta = fs::symlink_metadata(&root)
        .map_err(|err| CoreError::io(format!("检查游戏目录 {:?}", root), err))?;
    if is_reparse_point_meta(&meta) {
        return Err(CoreError::ReparsePointDetected { path: root });
    }
    if !meta.is_dir() {
        return Err(CoreError::InvalidArgument {
            field: "game_dir",
            reason: format!("游戏路径不是目录：{:?}", root),
        });
    }

    let mut remaining = MAX_SCAN_ENTRIES;
    if let Some(exe) = exe_relative {
        let exe = validate_safe_relative_path(exe)?;
        ensure_no_reparse_points_under_root(&root, &root.join(&exe))?;
        for dir in exe
            .ancestors()
            .skip(1)
            .take(2)
            .filter(|p| !p.as_os_str().is_empty())
        {
            let tree = scan_directory(&root, dir.to_owned(), 0, &mut remaining)?;
            let result = detect_tree(&root, &tree, &mut remaining, true);
            // NW.js 本身没有专用引擎枚举。命中其外壳时保留专用识别，否则结束兜底。
            if result.is_some() || has_nwjs_marker(&tree) || remaining == 0 {
                return Ok(result);
            }
        }
    }
    let tree = scan_directory(&root, PathBuf::new(), 0, &mut remaining)?;
    Ok(detect_tree(
        &root,
        &tree,
        &mut remaining,
        exe_relative.is_some(),
    ))
}

fn detect_tree(
    root: &Path,
    tree: &Directory,
    remaining: &mut usize,
    focused: bool,
) -> Option<EngineDetectionResult> {
    let (found, dir) = best_in_tree(root, tree, focused)?;
    // 外壳目录会占去两层深度。仅在外壳兜底时复用专用引擎规则，不解包或读取 ASAR。
    if found.engine == GameEngineKind::Electron {
        for path in ["resources/app", "resources/app.asar.unpacked"] {
            if let Some(app) = dir.dir(path)
                && let Ok(tree) = scan_directory(root, app.relative.clone(), 0, remaining)
                && let Some((inner, _)) = best_in_tree(root, &tree, focused)
                && inner.engine != GameEngineKind::Electron
            {
                return Some(inner.into_result());
            }
        }
    }
    Some(found.into_result())
}

/// 将更新工具排在普通游戏候选之后，避免默认选择浅层更新程序。
pub fn is_updater_path(relative: &str) -> bool {
    relative.split(['/', '\\']).any(|part| {
        part.eq_ignore_ascii_case("updater")
            || part.eq_ignore_ascii_case("updater.exe")
            || part.eq_ignore_ascii_case("update.exe")
    })
}

fn best_in_tree<'a>(
    root: &Path,
    tree: &'a Directory,
    focused: bool,
) -> Option<(EngineMatch<'a>, &'a Directory)> {
    let root_is_nwjs = has_nwjs_marker(tree);
    let mut best: Option<(EngineMatch<'_>, &Directory)> = None;
    let mut pending = std::collections::VecDeque::from([tree]);
    while let Some(dir) = pending.pop_front() {
        pending.extend(dir.dirs.iter().filter(|child| {
            !focused
                || !child
                    .relative
                    .file_name()
                    .is_some_and(|n| n.eq_ignore_ascii_case("updater"))
        }));
        if let Some(candidate) = detect_in_directory(root, dir)
            && (!root_is_nwjs || candidate.engine != GameEngineKind::Electron)
            && best
                .as_ref()
                .is_none_or(|(current, _)| candidate.confidence > current.confidence)
        {
            best = Some((candidate, dir));
        }
    }
    best
}

struct Directory {
    relative: PathBuf,
    dirs: Vec<Directory>,
    files: Vec<(String, PathBuf)>,
}

impl Directory {
    fn new(relative: PathBuf) -> Self {
        Self {
            relative,
            dirs: Vec::new(),
            files: Vec::new(),
        }
    }

    fn dir(&self, relative: &str) -> Option<&Self> {
        relative.split('/').try_fold(self, |parent, name| {
            parent.dirs.iter().find(|child| {
                child
                    .relative
                    .file_name()
                    .is_some_and(|part| part.eq_ignore_ascii_case(name))
            })
        })
    }

    fn file(&self, relative: &str) -> Option<&Path> {
        let (parent, name) = match relative.rsplit_once('/') {
            Some((parent, name)) => (self.dir(parent)?, name),
            None => (self, relative),
        };
        parent.find_file(|file| file == name)
    }

    fn find_file(&self, matches: impl Fn(&str) -> bool) -> Option<&Path> {
        self.files
            .iter()
            .find_map(|(name, path)| matches(name).then_some(path.as_path()))
    }
}

fn scan_directory(
    root: &Path,
    relative: PathBuf,
    depth: usize,
    remaining: &mut usize,
) -> CoreResult<Directory> {
    let mut dir = Directory::new(relative);
    if depth == MAX_SCAN_DEPTH || *remaining == 0 {
        return Ok(dir);
    }

    let path = root.join(&dir.relative);
    ensure_no_reparse_points_under_root(root, &path)?;
    let entries = fs::read_dir(&path)
        .map_err(|err| CoreError::io(format!("枚举游戏目录 {:?}", path), err))?;
    let mut batch = Vec::new();
    for entry in entries.take(*remaining) {
        *remaining -= 1;
        if let Ok(entry) = entry {
            batch.push(entry);
        }
    }
    // 达到上限时舍弃最后一个未经完整枚举的目录，避免结果取决于文件系统返回的任意前缀。
    if *remaining == 0 {
        return Ok(dir);
    }
    batch.sort_unstable_by_key(fs::DirEntry::file_name);

    for entry in batch {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if is_reparse_point_meta(&meta) {
            continue;
        }
        let name = entry.file_name();
        let relative = dir.relative.join(&name);
        if meta.is_file() {
            dir.files
                .push((name.to_string_lossy().to_ascii_lowercase(), relative));
        } else if meta.is_dir()
            && let Ok(child) = scan_directory(root, relative, depth + 1, remaining)
        {
            dir.dirs.push(child);
        }
    }
    Ok(dir)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Confidence {
    Wrapper,
    Archive,
    Named,
    Distinctive,
}

struct EngineMatch<'a> {
    engine: GameEngineKind,
    confidence: Confidence,
    rtp: Option<RtpKind>,
    signals: Vec<&'a Path>,
}

impl<'a> EngineMatch<'a> {
    fn new(engine: GameEngineKind, confidence: Confidence, signals: &[&'a Path]) -> Self {
        Self {
            engine,
            confidence,
            rtp: None,
            signals: signals.to_vec(),
        }
    }

    fn into_result(self) -> EngineDetectionResult {
        use GameEngineKind::*;
        use RuntimeModuleId::{LavFilters, NotoCjkJpFonts, VcRedistDx9};

        let (display_name, hint) = match self.engine {
            Kirikiri => ("吉里吉里 (Kirikiri)", "日文文本乱码时可尝试启用日区转区。"),
            BgiEthornell => ("BGI / Ethornell", "片头无法播放时可尝试启用 LAV Filters。"),
            Artemis => ("Artemis", "日文界面显示异常时可尝试启用日区转区。"),
            YuRis => ("YU-RIS", "请保留游戏原有的 pac 资源目录结构。"),
            RenPy => ("Ren'Py", "请使用随游戏附带的启动程序和运行环境。"),
            TyranoScript => ("TyranoScript / TyranoBuilder", "请选择游戏专用启动入口。"),
            Unity => (
                "Unity",
                "建议启用虚拟显卡，初次运行可从 8192 MB 内存配额起步。",
            ),
            Godot => (
                "Godot",
                "建议启用虚拟显卡并保留 PCK 资源包与启动程序的相对位置。",
            ),
            RpgMakerMvMz => ("RPG Maker MV / MZ", "请选择随游戏附带的桌面启动程序。"),
            RpgMakerLegacy => (
                "RPG Maker 旧版",
                "日文文件名或文本乱码时可尝试启用日区转区。",
            ),
            WolfRpg => (
                "WOLF RPG Editor",
                "遇到日文文件名或文本乱码时可尝试启用日区转区。",
            ),
            GameMaker => (
                "GameMaker Studio",
                "请将游戏启动程序与 data.win 或音频资源一同保留。",
            ),
            Electron => (
                "Electron (Chromium)",
                "若人物骨骼缺失、画面异常或严重卡顿，可手动勾选「启用 vGPU 显卡加速」并应用 WebGL 兼容参数，建议沙盒内存 8192 MB。",
            ),
        };
        let recommend_locale_emulator = matches!(
            self.engine,
            Kirikiri | BgiEthornell | Artemis | YuRis | RpgMakerLegacy | WolfRpg
        );
        let mut hints = vec![hint.to_owned()];
        let (mut recommended_runtimes, recommended_launch_args) = if self.engine == Electron {
            hints.push(
                "这些参数仅作用于默认断网沙盒内的游戏进程，不会削弱外层 Windows 沙盒的隔离边界。"
                    .into(),
            );
            hints.push("使用 --in-process-gpu 时，显卡驱动意外重置会使游戏进程直接退出。开启「允许联网」时不建议保留 --no-sandbox。".into());
            let args = vec![
                "--no-sandbox".into(),
                "--in-process-gpu".into(),
                "--use-gl=angle".into(),
                "--use-angle=d3d11".into(),
                "--ignore-gpu-blocklist".into(),
            ];
            (Vec::new(), args)
        } else {
            (vec![VcRedistDx9], Vec::new())
        };
        if recommend_locale_emulator {
            recommended_runtimes.extend([LavFilters, NotoCjkJpFonts]);
        }
        if let Some(module) = self.rtp.and_then(|kind| kind.runtime_module_id()) {
            recommended_runtimes.push(module);
        }
        let recommended_memory_mb = match self.engine {
            Unity | Electron => Some(8192),
            Godot => Some(6144),
            _ => None,
        };
        if let Some(rtp) = self.rtp {
            hints.push(format!("缺少标准素材时可选用 {}。", rtp.display_name()));
        }
        EngineDetectionResult {
            engine: self.engine,
            display_name: display_name.to_owned(),
            recommended_runtimes,
            recommend_locale_emulator,
            recommended_memory_mb,
            recommended_rtp: self.rtp,
            recommended_launch_args,
            hints,
            matched_signals: self
                .signals
                .into_iter()
                .take(MAX_MATCHED_SIGNALS)
                .map(|path| {
                    path.to_string_lossy()
                        .replace(std::path::MAIN_SEPARATOR, "/")
                })
                .collect(),
        }
    }
}

fn detect_in_directory<'a>(root: &Path, dir: &'a Directory) -> Option<EngineMatch<'a>> {
    use Confidence::{Archive, Distinctive, Named};
    use GameEngineKind::*;

    // 专属结构按固定顺序决胜，外壳标记不参与专用游戏引擎之间的判断。
    if let Some(player) = dir.file("unityplayer.dll") {
        return Some(EngineMatch::new(Unity, Distinctive, &[player]));
    }
    for data in &dir.dirs {
        if data
            .relative
            .file_name()?
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with("_data")
            && let Some(marker) = data
                .file("globalgamemanagers")
                .or_else(|| data.file("data.unity3d"))
                .or_else(|| {
                    data.dir("managed")
                        .map(|managed| managed.relative.as_path())
                })
        {
            return Some(EngineMatch::new(Unity, Distinctive, &[marker]));
        }
    }
    for prefix in ["www/js", "js"] {
        if let Some(js) = dir.dir(prefix)
            && let Some(script) = js.file("rpg_core.js").or_else(|| js.file("rmmz_core.js"))
        {
            return Some(EngineMatch::new(RpgMakerMvMz, Distinctive, &[script]));
        }
    }

    let tyrano = dir.dir("tyrano").map(|tyrano| tyrano.relative.as_path());
    let scenario = dir
        .dir("data/scenario")
        .map(|scenario| scenario.relative.as_path());
    let config = dir.file("data/system/config.tjs");
    if let Some(script) = dir
        .file("tyrano/tyrano.js")
        .or_else(|| dir.file("tyrano.js"))
    {
        return Some(EngineMatch::new(TyranoScript, Distinctive, &[script]));
    }
    if let Some((main, extra)) = tyrano.zip(scenario.or(config)) {
        return Some(EngineMatch::new(TyranoScript, Distinctive, &[main, extra]));
    }

    let wolf_data = dir.file("data/basicdata/game.dat");
    let wolf_db = dir.file("data/basicdata/sysdatabase.dat");
    if let Some(marker) = wolf_data.or(wolf_db) {
        return Some(EngineMatch::new(WolfRpg, Distinctive, &[marker]));
    }

    if let Some(godot) = detect_godot(root, dir) {
        return Some(godot);
    }
    let legacy = detect_legacy_rpg_maker(root, dir);
    if legacy
        .as_ref()
        .is_some_and(|found| found.confidence == Distinctive)
    {
        return legacy;
    }

    let renpy = dir.dir("renpy").map(|renpy| renpy.relative.as_path());
    let rpa = dir
        .dir("game")
        .and_then(|game| game.find_file(|name| name.ends_with(".rpa")));
    let python = dir.dir("lib").and_then(|lib| {
        lib.dirs.iter().find_map(|py| {
            let name = py
                .relative
                .file_name()?
                .to_string_lossy()
                .to_ascii_lowercase();
            (name.starts_with("py") && name.contains("-windows-")).then_some(py.relative.as_path())
        })
    });
    if let Some((main, extra)) = renpy.zip(rpa.or(python)).or_else(|| rpa.zip(python)) {
        return Some(EngineMatch::new(RenPy, Distinctive, &[main, extra]));
    }

    let bgi = dir.file("bgi.exe").or_else(|| dir.file("bgi.gdb"));
    let bgi_archive = dir.file("sysgrp.arc").or_else(|| dir.file("data01000.arc"));
    if let (Some(marker), Some(archive)) = (
        bgi,
        bgi_archive.or_else(|| dir.find_file(|name| name.ends_with(".arc"))),
    ) {
        return Some(EngineMatch::new(
            BgiEthornell,
            Distinctive,
            &[marker, archive],
        ));
    }
    let xp3 = dir.find_file(|name| name.ends_with(".xp3"));
    let krkr = dir.find_file(|name| name.starts_with("krkr") && name.ends_with(".exe"));
    if let Some((config, marker)) = config.zip(scenario.or(xp3).or(krkr)) {
        return Some(EngineMatch::new(Kirikiri, Distinctive, &[config, marker]));
    }
    if let (Some(archive), Some(plugin)) = (
        xp3,
        dir.dir("plugin")
            .and_then(|plugin| plugin.find_file(|name| name.ends_with(".dll"))),
    ) {
        return Some(EngineMatch::new(Kirikiri, Distinctive, &[archive, plugin]));
    }
    if let (Some(audio), Some(options)) = (dir.file("audiogroup1.dat"), dir.file("options.ini")) {
        return Some(EngineMatch::new(GameMaker, Distinctive, &[audio, options]));
    }

    if let Some(system) = dir.file("data/system.json")
        && let Some(script) = dir
            .dir("js")
            .and_then(|js| js.find_file(|name| name.starts_with("rmmz_") && name.ends_with(".js")))
    {
        return Some(EngineMatch::new(
            RpgMakerMvMz,
            Distinctive,
            &[system, script],
        ));
    }

    // RPG Maker MV 的兼容布局有较通用的目录名，排在 Tyrano 专属标记之后。
    let mv_layout = || {
        let system = dir.file("www/data/system.json")?;
        let js = dir.dir("www/js")?;
        Some(EngineMatch::new(
            RpgMakerMvMz,
            Named,
            &[system, &js.relative],
        ))
    };
    legacy
        .or_else(|| {
            [
                (Unity, dir.file("gameassembly.dll")),
                (TyranoScript, tyrano),
                (RenPy, renpy.or(rpa).or(python)),
                (WolfRpg, dir.file("data.wolf")),
                (GameMaker, dir.file("data.win")),
                (BgiEthornell, bgi.or(bgi_archive)),
                (
                    YuRis,
                    dir.file("pac/ysbin.ypf").or_else(|| dir.file("ysbin.ypf")),
                ),
                (Kirikiri, krkr.or_else(|| dir.file("data.xp3"))),
                (Artemis, dir.file("root.pfs")),
            ]
            .into_iter()
            .find_map(|(engine, marker)| Some(EngineMatch::new(engine, Named, &[marker?])))
        })
        .or_else(mv_layout)
        .or_else(|| {
            [
                (Kirikiri, xp3),
                (
                    Artemis,
                    dir.find_file(|name| name.ends_with(".pfs") || name.ends_with(".pfs.000")),
                ),
                (YuRis, dir.find_file(|name| name.ends_with(".ypf"))),
            ]
            .into_iter()
            .find_map(|(engine, archive)| Some(EngineMatch::new(engine, Archive, &[archive?])))
        })
        .or_else(|| detect_electron(dir))
}

fn has_nwjs_marker(dir: &Directory) -> bool {
    dir.files.iter().any(|(name, _)| {
        matches!(
            name.as_str(),
            "nw.exe" | "nw.dll" | "nw_elf.dll" | "nw_100_percent.pak" | "nw_200_percent.pak"
        )
    })
}

fn detect_electron<'a>(dir: &'a Directory) -> Option<EngineMatch<'a>> {
    let resources = dir.dir("resources")?;
    if has_nwjs_marker(dir) {
        return None;
    }

    let license = dir.file("license.electron.txt");
    let payload = resources
        .file("app.asar")
        .or_else(|| resources.file("default_app.asar"))
        .or_else(|| resources.file("electron.asar"))
        .or_else(|| license.and_then(|_| resources.file("app/package.json")))?;
    let found = |signals: &[&'a Path]| {
        Some(EngineMatch::new(
            GameEngineKind::Electron,
            Confidence::Wrapper,
            signals,
        ))
    };
    if let Some(license) = license {
        return found(&[payload, license]);
    }
    if let Some((egl, gles)) = dir.file("libegl.dll").zip(dir.file("libglesv2.dll")) {
        return found(&[payload, egl, gles]);
    }
    found(&[
        payload,
        dir.file("chrome_100_percent.pak")?,
        dir.file("icudtl.dat")?,
    ])
}

fn detect_godot<'a>(root: &Path, dir: &'a Directory) -> Option<EngineMatch<'a>> {
    let pack = dir.find_file(|name| name.ends_with(".pck"))?;
    if let Some(marker) = dir
        .file("project.godot")
        .or_else(|| dir.file("override.cfg"))
        .or_else(|| dir.dir(".godot").map(|godot| godot.relative.as_path()))
    {
        return Some(EngineMatch::new(
            GameEngineKind::Godot,
            Confidence::Distinctive,
            &[pack, marker],
        ));
    }
    let signature = dir.files.iter().find_map(|(name, path)| {
        if !name.ends_with(".pck") {
            return None;
        }
        let mut header = [0; 4];
        open_regular_file(root, path)?
            .read_exact(&mut header)
            .ok()?;
        (&header == b"GDPC").then_some(path.as_path())
    });
    signature.map(|path| EngineMatch::new(GameEngineKind::Godot, Confidence::Distinctive, &[path]))
}

fn detect_legacy_rpg_maker<'a>(root: &Path, dir: &'a Directory) -> Option<EngineMatch<'a>> {
    use Confidence::{Distinctive, Named};
    use RtpKind::*;

    let found = |kind, confidence, signals: &[&'a Path]| {
        let mut candidate = EngineMatch::new(GameEngineKind::RpgMakerLegacy, confidence, signals);
        candidate.rtp = Some(kind);
        Some(candidate)
    };

    if let Some(ini) = dir.file("game.ini")
        && let Some(kind) = read_small_ini(root, ini).and_then(|ini| rtp_from_library(&ini))
    {
        return found(kind, Distinctive, &[ini]);
    }
    for (archive, kind) in [
        ("game.rgss3a", RpgMakerVxAce),
        ("game.rgss2a", RpgMakerVx),
        ("game.rgssad", RpgMakerXp),
    ] {
        if let Some(path) = dir.file(archive) {
            return found(kind, Distinctive, &[path]);
        }
    }
    if let (Some(exe), Some(db)) = (dir.file("rpg_rt.exe"), dir.file("rpg_rt.ldb")) {
        if let Some(ini) = dir.file("rpg_rt.ini")
            && let Some(kind) = read_small_ini(root, ini).and_then(|ini| rtp_from_rpg_rt(&ini))
        {
            return found(kind, Distinctive, &[exe, db, ini]);
        }
        // RPG Maker 2000 与 2003 共用这些文件名，只能确认属于旧版引擎。
        return Some(EngineMatch::new(
            GameEngineKind::RpgMakerLegacy,
            Distinctive,
            &[exe, db],
        ));
    }
    if let Some(dll) = dir
        .find_file(|name| rgss_library_kind(name).is_some())
        .or_else(|| {
            dir.dir("system")?
                .find_file(|name| rgss_library_kind(name).is_some())
        })
        && let Some(kind) =
            rgss_library_kind(&dll.file_name()?.to_string_lossy().to_ascii_lowercase())
    {
        return found(kind, Named, &[dll]);
    }
    None
}

fn rgss_library_kind(name: &str) -> Option<RtpKind> {
    let generation = name
        .strip_prefix("rgss")?
        .strip_suffix(".dll")?
        .as_bytes()
        .first()?;
    match generation {
        b'1' => Some(RtpKind::RpgMakerXp),
        b'2' => Some(RtpKind::RpgMakerVx),
        b'3' => Some(RtpKind::RpgMakerVxAce),
        _ => None,
    }
}

fn rtp_from_library(ini: &str) -> Option<RtpKind> {
    ini_values(ini)
        .filter(|(name, _)| name.eq_ignore_ascii_case("library"))
        .find_map(|(_, value)| {
            // 只识别声明的文件名，不解析或打开配置里给出的路径。
            let name = value.rsplit(['/', '\\']).next()?.trim();
            rgss_library_kind(&name.to_ascii_lowercase())
        })
}

fn rtp_from_rpg_rt(ini: &str) -> Option<RtpKind> {
    ini_values(ini)
        .filter(|(name, _)| {
            ["engine", "engineversion", "rtp"]
                .iter()
                .any(|key| name.eq_ignore_ascii_case(key))
        })
        .find_map(|(_, value)| match value.to_ascii_lowercase().as_str() {
            "2000" | "rpg maker 2000" | "rpg maker 2000 rtp" => Some(RtpKind::RpgMaker2000),
            "2003" | "rpg maker 2003" | "rpg maker 2003 rtp" => Some(RtpKind::RpgMaker2003),
            _ => None,
        })
}

fn ini_values(ini: &str) -> impl Iterator<Item = (&str, &str)> {
    ini.lines().filter_map(|line| {
        let (name, value) = line.split_once('=')?;
        let value = value
            .split([';', '#'])
            .next()?
            .trim()
            .trim_matches(['\'', '"'])
            .trim();
        Some((name.trim(), value))
    })
}

fn read_small_ini(root: &Path, relative: &Path) -> Option<String> {
    let file = open_regular_file(root, relative)?;
    if file.metadata().ok()?.len() > MAX_INI_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_INI_BYTES).read_to_end(&mut bytes).ok()?;
    // 库名和代际标记是 ASCII。保留日文或中文旧编码文件中的 ASCII 键值，并兼容带 BOM 的 UTF-16。
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        let little_endian = bytes[0] == 0xff;
        let units: Vec<_> = bytes[2..]
            .chunks_exact(2)
            .map(|pair| {
                let pair = [pair[0], pair[1]];
                if little_endian {
                    u16::from_le_bytes(pair)
                } else {
                    u16::from_be_bytes(pair)
                }
            })
            .collect();
        Some(String::from_utf16_lossy(&units))
    } else {
        let body = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes);
        Some(String::from_utf8_lossy(body).into_owned())
    }
}

fn open_regular_file(root: &Path, relative: &Path) -> Option<File> {
    let path = root.join(relative);
    ensure_no_reparse_points_under_root(root, &path).ok()?;
    let meta = fs::symlink_metadata(&path).ok()?;
    if is_reparse_point_meta(&meta) || !meta.is_file() {
        return None;
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path).ok()?;
    let meta = file.metadata().ok()?;
    (meta.is_file() && !is_reparse_point_meta(&meta)).then_some(file)
}
