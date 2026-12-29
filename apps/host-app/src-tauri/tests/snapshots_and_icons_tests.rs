//! 第二关第一路（`feat/snapshots-and-icons`）完备单元与集成验收测试。
//!
//! 覆盖验证项：
//! 1. 自动快照滚动保留最近 10 份铁律（连续触发 13 次自动快照 + 3 次手动快照，验证最新 10 份 Auto 与全部 3 份 Manual 100% 完好）；
//! 2. 沙盒会话退出自动生成快照、单份快照删除及 `remove_game(game_id, true)` 连根卸载零残留；
//! 3. `restore_snapshot` 一键回滚 100% 还原存档与注册表、运行中拒绝回滚，以及含 `../../evil.txt` 等恶意路径穿越 ZIP 的安全拦截；
//! 4. 宿主机零执行静态 PE `.rsrc` 解析（内嵌 256px PNG `RT_ICON`、48px 32-bit BGRA DIB `RT_ICON`、32px 8-bit 调色板 DIB `RT_ICON`、系统只读 PE 及无图标优雅降级）与 `#RRGGBB` 主色调提取；
//! 5. 老版 RPG Maker `Game.ini`（UTF-8 / Shift-JIS / GBK / UTF-16LE）与 `RPG_RT.ini` 精简裸包 vs 完整包识别，以及 `refresh_game_visuals` 联动刷新。
//!
//! 测试红线：全程零 `wsb.exe` 调用，测试数据严格限制在工作区 `target/test-vault-snapicon-*` 并在 `Drop` 时自动清理，严禁触碰 `D:\GalVaultData`。

mod common;

use std::fs;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use galvault_core::{
    CoreError, CoreResult, MAX_ZIP_ENTRIES, MappedFolderSpec, RtpKind, SAVE_SUBDIR_NAMES,
    SandboxExecRequest, SandboxPolicy, SandboxProvider, SandboxRunAs, SandboxStartConfig,
    SnapshotKind, SnapshotMeta, VaultLayout, build_wsb_inline_xml, paths_overlap,
    validate_mapped_folder,
};
use galvault_host::pe_icon::{
    PNG_SIGNATURE, RT_GROUP_ICON, RT_ICON, decode_png_to_rgba, encode_rgba_png_deflate,
    extract_exe_visuals, extract_visuals_from_pe_reader,
};
use galvault_host::sentinel::inspect_snapshot_zip_is_clean;
use galvault_host::snapshot_manager::{
    compute_file_sha256, create_snapshot_in_vault_with_entry_limit,
    create_snapshot_in_vault_with_limits, create_snapshot_in_vault_with_zip_limits,
    migrate_legacy_snapshots_if_needed, restore_snapshot_zip_to_profile,
};
use galvault_host::{
    AppSettings, GalVaultService, ImportGameFolderRequest, NoopSessionEventSink,
    SessionOrchestratorTuning, SettingsStore, TimeSource, VaultDb,
};
use uuid::Uuid;

// =============================================================================
// 隔离测试夹具与 Mock SandboxProvider
// =============================================================================

struct TestSandboxEnv {
    base_dir: PathBuf,
    config_dir: PathBuf,
    vault_dir: PathBuf,
    staging_dir: PathBuf,
    fake_agent_bin: PathBuf,
}

impl TestSandboxEnv {
    fn new(case_name: &str) -> Self {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .expect("定位工作区根目录");

        let unique = format!(
            "test-vault-snapicon-{}-{}",
            case_name,
            &Uuid::new_v4().simple().to_string()[..8]
        );
        let base_dir = workspace_root.join("target").join(unique);
        let config_dir = base_dir.join("app-config");
        let vault_dir = base_dir.join("vault");
        let staging_dir = base_dir.join("staging");
        fs::create_dir_all(&staging_dir).expect("创建 staging 目录");

        let fake_agent_bin = staging_dir.join("galvault-guest-agent.exe");
        fs::write(
            &fake_agent_bin,
            common::guest_agent_pe_fixture(b"snapshots"),
        )
        .expect("写入模拟守护程序字节");

        Self {
            base_dir,
            config_dir,
            vault_dir,
            staging_dir,
            fake_agent_bin,
        }
    }

    fn create_service(
        &self,
        provider: Arc<dyn SandboxProvider>,
        clock: Arc<dyn TimeSource>,
    ) -> GalVaultService {
        fs::create_dir_all(&self.config_dir).expect("创建隔离配置目录");
        let settings_json = serde_json::to_string_pretty(&AppSettings {
            vault_path: self.vault_dir.to_string_lossy().into_owned(),
            theme_mode: "dark".to_string(),
            shelf_view_mode: "shelf3d".to_string(),
            ..AppSettings::default()
        })
        .unwrap();
        fs::write(self.config_dir.join("settings.json"), settings_json).unwrap();

        let tuning = SessionOrchestratorTuning {
            existing_login_poll_interval: Duration::from_millis(10),
            existing_login_timeout: Duration::from_secs(2),
            running_confirm_threshold: Duration::from_millis(20),
            list_monitor_interval: Duration::from_millis(15),
        };

        GalVaultService::new(
            SettingsStore::new(&self.config_dir),
            provider,
            Arc::new(NoopSessionEventSink),
        )
        .unwrap()
        .with_test_options(tuning, clock, Some(self.fake_agent_bin.clone()))
    }
}

impl Drop for TestSandboxEnv {
    fn drop(&mut self) {
        let _ = galvault_host::snapshot_manager::remove_dir_all_force(&self.base_dir);
    }
}

struct MonotonicFakeClock {
    seq: AtomicU64,
    elapsed: u64,
}

impl MonotonicFakeClock {
    fn new(elapsed: u64) -> Self {
        Self {
            seq: AtomicU64::new(1),
            elapsed,
        }
    }
}

impl TimeSource for MonotonicFakeClock {
    fn now_utc_rfc3339(&self) -> String {
        let n = self.seq.fetch_add(1, Ordering::SeqCst);
        let hour = 12 + (n / 3600) % 10;
        let min = (n / 60) % 60;
        let sec = n % 60;
        format!("2026-11-27T{hour:02}:{min:02}:{sec:02}.000Z")
    }

    fn elapsed_seconds(&self, _started_instant: Instant) -> u64 {
        self.elapsed
    }
}

struct ControllableMockProvider {
    active_ids: Mutex<Vec<String>>,
    config: Mutex<Option<SandboxStartConfig>>,
    hang_until_stopped: bool,
    seq: AtomicUsize,
}

impl ControllableMockProvider {
    fn new(hang_until_stopped: bool) -> Self {
        Self {
            active_ids: Mutex::new(Vec::new()),
            config: Mutex::new(None),
            hang_until_stopped,
            seq: AtomicUsize::new(1),
        }
    }
}

impl SandboxProvider for ControllableMockProvider {
    fn start(&self, config: &SandboxStartConfig) -> CoreResult<String> {
        let _xml = build_wsb_inline_xml(config)?;
        *self.config.lock().unwrap() = Some(config.clone());
        let n = self.seq.fetch_add(1, Ordering::SeqCst);
        let id = format!("mock-snap-sb-{n:03}");
        self.active_ids.lock().unwrap().push(id.clone());
        Ok(id)
    }

    fn connect(&self, _sandbox_id: &str) -> CoreResult<()> {
        Ok(())
    }

    fn exec(&self, sandbox_id: &str, request: &SandboxExecRequest) -> CoreResult<i32> {
        if request.run_as == SandboxRunAs::ExistingLogin && self.hang_until_stopped {
            let (path, receipt) =
                common::mock_launch_receipt(self.config.lock().unwrap().as_ref().unwrap());
            fs::write(path, serde_json::to_vec(&receipt).unwrap()).unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if !self
                    .active_ids
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|x| x == sandbox_id)
                {
                    return Err(CoreError::SandboxProvider {
                        operation: "exec",
                        exit_code: Some(1),
                        message: "沙盒已停止".to_string(),
                    });
                }
                std::thread::sleep(Duration::from_millis(15));
            }
        } else if request.run_as == SandboxRunAs::ExistingLogin {
            std::thread::sleep(Duration::from_millis(25));
            common::write_mock_completed(self.config.lock().unwrap().as_ref().unwrap());
        }
        Ok(0)
    }

    fn share(&self, _sandbox_id: &str, folder: &MappedFolderSpec) -> CoreResult<()> {
        validate_mapped_folder(folder)?;
        Ok(())
    }

    fn list(&self) -> CoreResult<Vec<String>> {
        Ok(self.active_ids.lock().unwrap().clone())
    }

    fn stop(&self, sandbox_id: &str) -> CoreResult<()> {
        self.active_ids
            .lock()
            .unwrap()
            .retain(|id| id != sandbox_id);
        Ok(())
    }
}

// =============================================================================
// 测试辅助构造器：原始 Stored ZIP 生成器（用于构造恶意路径）与静态测试 PE 生成器
// =============================================================================

/// 构造包含任意原始条目路径名（如 `../../evil.txt`）的合法 PKZIP 字节流，用于严格验证防 Zip-Slip 拦截。
fn build_raw_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central_dir = Vec::new();

    for &(name, data) in entries {
        let local_offset = out.len() as u32;
        let name_bytes = name.as_bytes();
        let crc = zip_crc32(data);
        let size = data.len() as u32;

        // Local File Header (0x04034B50)
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method = 0 (Stored)
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central Directory Header (0x02014B50)
        central_dir.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // flags
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // method = 0
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk number
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attr
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attr
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central_dir.len() as u32;
    out.extend_from_slice(&central_dir);

    // End of Central Directory Record (0x06054B50)
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk num
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    out
}

fn zip_crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// 单帧测试图标输入描述：(nID, bWidth, bHeight, wBitCount, raw_icon_payload)。
struct TestIconEntry {
    id: u16,
    width_byte: u8,
    height_byte: u8,
    bit_count: u16,
    payload: Vec<u8>,
}

/// 构造包含标准三层 `.rsrc` 资源目录（`RT_GROUP_ICON = 14` + `RT_ICON = 3`）的纯净无害 PE32+ 文件字节流。
fn build_synthetic_pe64_with_icons(icons: &[TestIconEntry]) -> Vec<u8> {
    let rsrc_rva: u32 = 0x2000;
    let rsrc_file_off: usize = 0x200;

    // 构造 GRPICONDIR (6 + N * 14 bytes)
    let mut grp_data = Vec::with_capacity(6 + icons.len() * 14);
    grp_data.extend_from_slice(&0u16.to_le_bytes()); // idReserved = 0
    grp_data.extend_from_slice(&1u16.to_le_bytes()); // idType = 1 (Icon)
    grp_data.extend_from_slice(&(icons.len() as u16).to_le_bytes());
    for ic in icons {
        grp_data.push(ic.width_byte);
        grp_data.push(ic.height_byte);
        grp_data.push(0); // bColorCount
        grp_data.push(0); // bReserved
        grp_data.extend_from_slice(&1u16.to_le_bytes()); // wPlanes = 1
        grp_data.extend_from_slice(&ic.bit_count.to_le_bytes());
        grp_data.extend_from_slice(&(ic.payload.len() as u32).to_le_bytes());
        grp_data.extend_from_slice(&ic.id.to_le_bytes()); // nID
    }

    // 规划 .rsrc 节内部相对偏移：
    // - Root Dir (Type 层): 16 + 2 * 8 = 32 bytes [0..32]
    // - Type 3 (RT_ICON) L2 Dir: 16 + N * 8 bytes
    // - Type 14 (RT_GROUP_ICON) L2 Dir: 16 + 1 * 8 = 24 bytes
    // - N 个 RT_ICON 的 L3 Language Dir: N * (16 + 8) = N * 24 bytes
    // - 1 个 RT_GROUP_ICON 的 L3 Language Dir: 24 bytes
    // - (N + 1) 个 IMAGE_RESOURCE_DATA_ENTRY: (N + 1) * 16 bytes
    // - 紧接所有原始数据块（4 字节对齐）
    let n = icons.len();
    let root_off = 0usize;
    let icon_l2_off = root_off + 32;
    let grp_l2_off = icon_l2_off + 16 + n * 8;
    let icon_l3_base = grp_l2_off + 24;
    let grp_l3_off = icon_l3_base + n * 24;
    let data_entries_base = grp_l3_off + 24;
    let payloads_start = (data_entries_base + (n + 1) * 16).next_multiple_of(8);

    let mut rsrc = vec![0u8; payloads_start];

    let write_dir_header = |buf: &mut [u8], off: usize, id_entries: u16| {
        buf[off + 14..off + 16].copy_from_slice(&id_entries.to_le_bytes());
    };
    let write_dir_entry =
        |buf: &mut [u8], off: usize, id: u32, target_off: u32, is_subdir: bool| {
            let field = if is_subdir {
                target_off | 0x8000_0000
            } else {
                target_off
            };
            buf[off..off + 4].copy_from_slice(&id.to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&field.to_le_bytes());
        };

    // Root: RT_ICON (3) & RT_GROUP_ICON (14)
    write_dir_header(&mut rsrc, root_off, 2);
    write_dir_entry(&mut rsrc, root_off + 16, RT_ICON, icon_l2_off as u32, true);
    write_dir_entry(
        &mut rsrc,
        root_off + 24,
        RT_GROUP_ICON,
        grp_l2_off as u32,
        true,
    );

    // RT_ICON L2 + L3 + DataEntry + Payload
    write_dir_header(&mut rsrc, icon_l2_off, n as u16);
    for (idx, ic) in icons.iter().enumerate() {
        let l3_off = icon_l3_base + idx * 24;
        let de_off = data_entries_base + idx * 16;
        write_dir_entry(
            &mut rsrc,
            icon_l2_off + 16 + idx * 8,
            u32::from(ic.id),
            l3_off as u32,
            true,
        );
        write_dir_header(&mut rsrc, l3_off, 1);
        write_dir_entry(&mut rsrc, l3_off + 16, 1033, de_off as u32, false);

        while !rsrc.len().is_multiple_of(4) {
            rsrc.push(0);
        }
        let payload_rel = rsrc.len() as u32;
        rsrc.extend_from_slice(&ic.payload);

        let payload_rva = rsrc_rva + payload_rel;
        let payload_len = ic.payload.len() as u32;
        rsrc[de_off..de_off + 4].copy_from_slice(&payload_rva.to_le_bytes());
        rsrc[de_off + 4..de_off + 8].copy_from_slice(&payload_len.to_le_bytes());
    }

    // RT_GROUP_ICON L2 + L3 + DataEntry + grp_data
    let grp_de_off = data_entries_base + n * 16;
    write_dir_header(&mut rsrc, grp_l2_off, 1);
    write_dir_entry(&mut rsrc, grp_l2_off + 16, 1, grp_l3_off as u32, true);
    write_dir_header(&mut rsrc, grp_l3_off, 1);
    write_dir_entry(&mut rsrc, grp_l3_off + 16, 1033, grp_de_off as u32, false);

    while !rsrc.len().is_multiple_of(4) {
        rsrc.push(0);
    }
    let grp_rel = rsrc.len() as u32;
    rsrc.extend_from_slice(&grp_data);

    let grp_rva = rsrc_rva + grp_rel;
    let grp_len = grp_data.len() as u32;
    rsrc[grp_de_off..grp_de_off + 4].copy_from_slice(&grp_rva.to_le_bytes());
    rsrc[grp_de_off + 4..grp_de_off + 8].copy_from_slice(&grp_len.to_le_bytes());

    let rsrc_unpadded_len = rsrc.len() as u32;
    while !rsrc.len().is_multiple_of(0x200) {
        rsrc.push(0);
    }
    let rsrc_raw_size = rsrc.len() as u32;

    // 拼装 PE32+ 头 + Section Table（置于 0..0x200）
    let mut pe = vec![0u8; rsrc_file_off];
    pe[0..2].copy_from_slice(b"MZ");
    let pe_off = 0x80usize;
    pe[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());

    // NT Signature + COFF File Header (24 bytes)
    pe[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    pe[pe_off + 4..pe_off + 6].copy_from_slice(&0x8664u16.to_le_bytes()); // Machine = AMD64
    pe[pe_off + 6..pe_off + 8].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
    let opt_size = 240u16; // 标准 PE32+ OptionalHeader 大小
    pe[pe_off + 20..pe_off + 22].copy_from_slice(&opt_size.to_le_bytes());
    pe[pe_off + 22..pe_off + 24].copy_from_slice(&0x0002u16.to_le_bytes()); // Executable

    // Optional Header (PE32+ Magic = 0x020B)
    let opt_off = pe_off + 24;
    pe[opt_off..opt_off + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    pe[opt_off + 108..opt_off + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes = 16
    // DataDirectory[2] (Resource) at opt_off + 112 + 16 = opt_off + 128
    let dd_rsrc = opt_off + 128;
    pe[dd_rsrc..dd_rsrc + 4].copy_from_slice(&rsrc_rva.to_le_bytes());
    pe[dd_rsrc + 4..dd_rsrc + 8].copy_from_slice(&rsrc_unpadded_len.to_le_bytes());

    // Section Header [0]: .rsrc (40 bytes)
    let sec_off = opt_off + (opt_size as usize);
    pe[sec_off..sec_off + 5].copy_from_slice(b".rsrc");
    pe[sec_off + 8..sec_off + 12].copy_from_slice(&rsrc_unpadded_len.to_le_bytes()); // VirtualSize
    pe[sec_off + 12..sec_off + 16].copy_from_slice(&rsrc_rva.to_le_bytes()); // VirtualAddress
    pe[sec_off + 16..sec_off + 20].copy_from_slice(&rsrc_raw_size.to_le_bytes()); // SizeOfRawData
    pe[sec_off + 20..sec_off + 24].copy_from_slice(&(rsrc_file_off as u32).to_le_bytes()); // PointerToRawData

    pe.extend_from_slice(&rsrc);
    pe
}

/// 构造 32-bit BGRA DIB 图标帧（`BITMAPINFOHEADER` + 自底向上 BGRA XOR + 1-bit AND 掩码）。
fn build_32bit_bgra_dib(size: u32, rgba: &[u8]) -> Vec<u8> {
    assert_eq!(rgba.len(), (size * size * 4) as usize);
    let mask_stride = (size.div_ceil(32) * 4) as usize;
    let xor_len = (size * size * 4) as usize;
    let and_len = mask_stride * (size as usize);
    let mut dib = Vec::with_capacity(40 + xor_len + and_len);

    dib.extend_from_slice(&40u32.to_le_bytes());
    dib.extend_from_slice(&(size as i32).to_le_bytes());
    dib.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    dib.extend_from_slice(&1u16.to_le_bytes());
    dib.extend_from_slice(&32u16.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&((xor_len + and_len) as u32).to_le_bytes());
    dib.extend_from_slice(&[0u8; 16]);

    for y in (0..size as usize).rev() {
        for x in 0..size as usize {
            let i = (y * (size as usize) + x) * 4;
            dib.push(rgba[i + 2]); // B
            dib.push(rgba[i + 1]); // G
            dib.push(rgba[i]); // R
            dib.push(rgba[i + 3]); // A
        }
    }
    for y in (0..size as usize).rev() {
        let mut row = vec![0u8; mask_stride];
        for x in 0..size as usize {
            if rgba[(y * (size as usize) + x) * 4 + 3] == 0 {
                row[x / 8] |= 1 << (7 - (x % 8));
            }
        }
        dib.extend_from_slice(&row);
    }
    dib
}

/// 构造 8-bit 256 色调色板 + 1-bit AND 透明掩码的老游戏 DIB 图标帧。
fn build_8bit_palette_dib(size: u32, main_rgb: [u8; 3]) -> Vec<u8> {
    let w = size as usize;
    let xor_stride = (w * 8).div_ceil(32) * 4;
    let and_stride = w.div_ceil(32) * 4;
    let mut dib = Vec::new();

    dib.extend_from_slice(&40u32.to_le_bytes());
    dib.extend_from_slice(&(size as i32).to_le_bytes());
    dib.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    dib.extend_from_slice(&1u16.to_le_bytes());
    dib.extend_from_slice(&8u16.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&[0u8; 16]);

    // 256 项 BGRA 调色板：索引 0 为背景黑，索引 1 为主色 main_rgb
    for i in 0..256 {
        if i == 1 {
            dib.extend_from_slice(&[main_rgb[2], main_rgb[1], main_rgb[0], 0]);
        } else {
            dib.extend_from_slice(&[0, 0, 0, 0]);
        }
    }

    // XOR 数据：外圈 2px 边框使用索引 0（配合 AND 掩码透明），中心使用索引 1
    for y in (0..w).rev() {
        let mut row = vec![0u8; xor_stride];
        for (x, pixel) in row.iter_mut().enumerate().take(w) {
            let is_border = x < 2 || y < 2 || x + 2 >= w || y + 2 >= w;
            *pixel = if is_border { 0 } else { 1 };
        }
        dib.extend_from_slice(&row);
    }

    // AND 掩码：外圈边框置 1（透明），中心置 0（不透明）
    for y in (0..w).rev() {
        let mut row = vec![0u8; and_stride];
        for x in 0..w {
            let is_border = x < 2 || y < 2 || x + 2 >= w || y + 2 >= w;
            if is_border {
                row[x / 8] |= 1 << (7 - (x % 8));
            }
        }
        dib.extend_from_slice(&row);
    }
    dib
}

fn parse_hex_rgb(hex: &str) -> [u8; 3] {
    assert_eq!(hex.len(), 7, "主题色必须符合 #RRGGBB 长度: {hex}");
    assert!(hex.starts_with('#'), "主题色必须以 '#' 开头: {hex}");
    let r = u8::from_str_radix(&hex[1..3], 16).expect("合法 R 十六进制");
    let g = u8::from_str_radix(&hex[3..5], 16).expect("合法 G 十六进制");
    let b = u8::from_str_radix(&hex[5..7], 16).expect("合法 B 十六进制");
    [r, g, b]
}

// =============================================================================
// 1. 测试连续 13 次自动快照 + 3 次手动快照滚动淘汰铁律、退出自动快照与彻底卸载零残留
// =============================================================================

#[test]
fn t01_auto_snapshot_prunes_at_10_while_manual_snapshots_stay_forever_and_uninstall_cleans_all() {
    let env = TestSandboxEnv::new("retention");
    let provider = Arc::new(ControllableMockProvider::new(false));
    let clock = Arc::new(MonotonicFakeClock::new(45));
    let service = env.create_service(provider, clock);

    let src_dir = env.staging_dir.join("RetentionNovel");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("Game.exe"), b"DUMMY_EXE_BYTES").unwrap();

    let game = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: src_dir.to_string_lossy().into_owned(),
            title: "时光回廊".to_string(),
            exe_relative_path: "Game.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy::default(), // auto_snapshot_on_exit 默认 true
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();

    let vault = VaultLayout::new(&env.vault_dir).unwrap();
    let saves_roaming = vault
        .saves_dir(&game.game_id)
        .unwrap()
        .join("AppData_Roaming");
    let reg_file = vault.registry_file_path(&game.game_id).unwrap();
    let snapshots_dir = vault.snapshots_dir(&game.game_id).unwrap();

    fs::write(saves_roaming.join("progress.sav"), b"chapter=0").unwrap();
    fs::write(
        &reg_file,
        "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\GalTest]\r\n",
    )
    .unwrap();

    // 第 1 次自动快照：通过真实沙盒会话启动 -> 正常退出回收自动触发！
    let _ = service.launch_game(&game.game_id, None).unwrap();
    assert!(service.wait_for_session_idle(Duration::from_secs(3)));

    let after_first_exit = service.list_snapshots(&game.game_id).unwrap();
    assert_eq!(
        after_first_exit.len(),
        1,
        "退出游戏后应自动创建第 1 份 Auto 快照"
    );
    assert_eq!(after_first_exit[0].kind, SnapshotKind::Auto);
    let first_auto_id = after_first_exit[0].snapshot_id.clone();

    // 紧接着穿插创建：最早的手动快照 M1 + 剩余 12 次自动快照（累计 13 次 Auto）+ 手动快照 M2（默认备注）+ 手动快照 M3
    let m1 = service
        .create_manual_snapshot(&game.game_id, Some("序章关键抉择前".to_string()))
        .unwrap();
    assert_eq!(m1.kind, SnapshotKind::Manual);
    assert_eq!(m1.note.as_deref(), Some("序章关键抉择前"));

    let mut all_auto_ids = vec![first_auto_id];
    for step in 2..=7 {
        fs::write(
            saves_roaming.join("progress.sav"),
            format!("chapter={step}"),
        )
        .unwrap();
        let auto_snap = service
            .create_auto_snapshot(&game.game_id, Some(format!("自动点 #{step}")))
            .unwrap();
        all_auto_ids.push(auto_snap.snapshot_id);
    }

    // 传入空空白备注，验证自动填充默认备注 "手动存档点"
    let m2 = service
        .create_manual_snapshot(&game.game_id, Some("   ".to_string()))
        .unwrap();
    assert_eq!(m2.kind, SnapshotKind::Manual);
    assert_eq!(m2.note.as_deref(), Some("手动存档点"));

    for step in 8..=13 {
        fs::write(
            saves_roaming.join("progress.sav"),
            format!("chapter={step}"),
        )
        .unwrap();
        let auto_snap = service
            .create_auto_snapshot(&game.game_id, Some(format!("自动点 #{step}")))
            .unwrap();
        all_auto_ids.push(auto_snap.snapshot_id);
    }

    let m3 = service
        .create_manual_snapshot(&game.game_id, Some("真结局通关存档".to_string()))
        .unwrap();

    assert_eq!(all_auto_ids.len(), 13);

    // 核心验收断言：总共必须精准剩余 10 份最新 Auto + 3 份 Manual = 13 份！
    let final_snaps = service.list_snapshots(&game.game_id).unwrap();
    assert_eq!(final_snaps.len(), 13);

    let retained_autos: Vec<_> = final_snaps
        .iter()
        .filter(|s| s.kind == SnapshotKind::Auto)
        .collect();
    let retained_manuals: Vec<_> = final_snaps
        .iter()
        .filter(|s| s.kind == SnapshotKind::Manual)
        .collect();

    assert_eq!(
        retained_autos.len(),
        10,
        "自动快照必须严格滚动保留最新 10 份"
    );
    assert_eq!(retained_manuals.len(), 3, "3 份手动快照必须 100% 永久保留");

    // 最早的 3 份自动快照（索引 0, 1, 2）必须已从 DB 和磁盘双双淘汰清除
    for evicted_id in &all_auto_ids[0..3] {
        assert!(
            !retained_autos.iter().any(|s| &s.snapshot_id == evicted_id),
            "过期自动快照 {evicted_id} 应已从数据库移除"
        );
        assert!(
            !snapshots_dir.join(format!("{evicted_id}.zip")).exists(),
            "过期自动快照 {evicted_id}.zip 应已从磁盘清理"
        );
    }

    // 最新的 10 份自动快照（索引 3..13）与全部 3 份手动快照磁盘文件必须 100% 存在且非空
    for kept_id in &all_auto_ids[3..13] {
        assert!(retained_autos.iter().any(|s| &s.snapshot_id == kept_id));
        let zip_p = snapshots_dir.join(format!("{kept_id}.zip"));
        assert!(zip_p.is_file() && zip_p.metadata().unwrap().len() > 32);
    }
    for manual in [&m1, &m2, &m3] {
        assert!(
            retained_manuals
                .iter()
                .any(|s| s.snapshot_id == manual.snapshot_id),
            "手动快照 {} 绝不能被自动滚动淘汰误删",
            manual.snapshot_id
        );
        let zip_p = snapshots_dir.join(&manual.file_name);
        assert!(zip_p.is_file() && zip_p.metadata().unwrap().len() > 32);
    }

    // 验证单份快照删除（delete_snapshot）同步移除磁盘 .zip 与数据库记录
    service
        .delete_snapshot(&game.game_id, &m2.snapshot_id)
        .unwrap();
    assert!(!snapshots_dir.join(&m2.file_name).exists());
    assert_eq!(service.list_snapshots(&game.game_id).unwrap().len(), 12);

    // 故意将存档中的一个文件设为只读，验证 remove_game(game_id, true) 依然彻底清除零残留
    let ro_save = saves_roaming.join("readonly_slot.sav");
    fs::write(&ro_save, b"locked").unwrap();
    let mut perms = fs::metadata(&ro_save).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_save, perms).unwrap();

    let profile_dir = vault.profile_dir(&game.game_id).unwrap();
    let managed_game_dir = vault.game_dir(&game.game_id).unwrap();
    let spec_dir = vault.game_spec_dir(&game.game_id).unwrap();
    assert!(!paths_overlap(&snapshots_dir, &profile_dir).unwrap());
    assert!(
        !vault
            .legacy_game_snapshots_dir(&game.game_id)
            .unwrap()
            .exists(),
        "新创建快照严禁落在沙盒可写 Profiles/<GameID>/Snapshots"
    );
    assert!(profile_dir.exists() && managed_game_dir.exists() && snapshots_dir.exists());

    service.remove_game(&game.game_id, true).unwrap();
    assert!(!profile_dir.exists(), "卸载后 Profiles/<GameID> 必须零残留");
    assert!(
        !snapshots_dir.exists(),
        "卸载后宿主机独占 Snapshots/<GameID> 必须零残留"
    );
    assert!(!spec_dir.exists(), "卸载后 Specs/<GameID> 必须零残留");
    assert!(
        !managed_game_dir.exists(),
        "卸载后托管 Games/<GameID> 必须零残留"
    );
    assert!(service.list_snapshots(&game.game_id).unwrap().is_empty());
}

// =============================================================================
// 2. 测试一键安全回滚 100% 还原、运行中拒绝回滚与 Zip-Slip（../../evil.txt）安全拦截
// =============================================================================

#[test]
fn t02_restore_snapshot_recovers_exact_state_blocks_active_session_and_rejects_zip_slip() {
    let env = TestSandboxEnv::new("restore");
    let provider = Arc::new(ControllableMockProvider::new(true)); // 保持沙盒挂载直至主动 stop
    let clock = Arc::new(MonotonicFakeClock::new(30));
    let service = env.create_service(provider, clock);

    let src_dir = env.staging_dir.join("RollbackGame");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("Start.exe"), b"DUMMY_EXE").unwrap();

    let game = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: src_dir.to_string_lossy().into_owned(),
            title: "命运石分支".to_string(),
            exe_relative_path: "Start.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy {
                auto_snapshot_on_exit: false,
                ..SandboxPolicy::default()
            },
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();

    let vault = VaultLayout::new(&env.vault_dir).unwrap();
    let saves_dir = vault.saves_dir(&game.game_id).unwrap();
    let reg_file = vault.registry_file_path(&game.game_id).unwrap();

    // 写入历史基准存档（含中日文 Unicode 与嵌套子目录）与注册表增量文件
    let slot_file = saves_dir.join(r"AppData_Roaming\Studio\save_01.dat");
    let doc_cfg = saves_dir.join(r"Documents\system_設定.json");
    fs::create_dir_all(slot_file.parent().unwrap()).unwrap();
    let original_save_bytes = "Route=TrueEnd\nHeroine=达妮娅\nScore=9999".as_bytes();
    let original_doc_bytes = br#"{"fullscreen":false,"textSpeed":85}"#;
    let original_reg_bytes = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\Steins]\r\n\"Cleared\"=dword:00000001\r\n".as_bytes();

    fs::write(&slot_file, original_save_bytes).unwrap();
    fs::write(&doc_cfg, original_doc_bytes).unwrap();
    fs::write(&reg_file, original_reg_bytes).unwrap();

    // 创建干净手动快照
    let clean_snap = service
        .create_manual_snapshot(&game.game_id, Some("分歧点干净快照".to_string()))
        .unwrap();

    // 模拟后续游玩破坏了存档与注册表：覆盖存档、删除配置、新增脏文件、篡改注册表
    fs::write(&slot_file, b"CORRUPTED_BAD_END_DATA").unwrap();
    fs::remove_file(&doc_cfg).unwrap();
    let extra_junk = saves_dir.join(r"SavedGames\junk_extra.tmp");
    fs::write(&extra_junk, b"EXTRA_JUNK").unwrap();
    fs::write(&reg_file, b"TAMPERED_REGISTRY_CONTENT").unwrap();

    // 验证保护 1：当游戏正在沙盒运行中时，拒绝回滚并提示先关闭游戏
    let _active = service.launch_game(&game.game_id, None).unwrap();
    let active_err = service
        .restore_snapshot(&game.game_id, &clean_snap.snapshot_id)
        .expect_err("游戏运行期间必须拒绝执行快照回滚");
    assert!(
        active_err.contains("正在启动、运行、结算或执行独占操作"),
        "错误信息应明确提示先关闭游戏，实际：{active_err}"
    );
    service.stop_active_game().unwrap();
    assert!(service.wait_for_session_idle(Duration::from_secs(2)));

    // 验证保护 2：恶意构造含 `../../evil.txt`、`Saves/../../escape.txt` 与非法根前缀的 ZIP，必须全部被拦截且不破坏现有文件
    type RawZipEntry<'a> = (&'a str, &'a [u8]);
    type MaliciousZipCase<'a> = (&'a str, &'a [RawZipEntry<'a>]);

    let malicious_cases: &[MaliciousZipCase<'_>] = &[
        (
            "root_traversal",
            &[
                ("Saves/AppData_Roaming/ok.sav", b"ok"),
                ("../../evil.txt", b"MALICIOUS_PAYLOAD"),
            ],
        ),
        (
            "nested_traversal",
            &[("Saves/../../escape.txt", b"ESCAPE_PAYLOAD")],
        ),
        (
            "illegal_top_prefix",
            &[("Snapshots/ hijack.zip", b"WRONG_PREFIX")],
        ),
        (
            "reserved_device",
            &[("Saves/Documents/CON.txt", b"DEVICE_ATTACK")],
        ),
    ];

    for (case_label, entries) in malicious_cases {
        let evil_zip_path = env.staging_dir.join(format!("malicious_{case_label}.zip"));
        fs::write(&evil_zip_path, build_raw_stored_zip(entries)).unwrap();

        let res = restore_snapshot_zip_to_profile(&vault, &game.game_id, &evil_zip_path);
        assert!(res.is_err(), "恶意快照用例 [{case_label}] 必须被安全拒绝");
    }

    // 确认外层目录绝未写入 evil.txt / escape.txt，且回滚前被篡改的当前目录未被半途损坏清空
    assert!(!env.vault_dir.join("evil.txt").exists());
    assert!(!env.vault_dir.join("Profiles").join("evil.txt").exists());
    assert!(!env.vault_dir.join("Profiles").join("escape.txt").exists());
    assert_eq!(
        fs::read(&slot_file).unwrap(),
        b"CORRUPTED_BAD_END_DATA",
        "恶意快照被拒后原存档文件应保持事务前状态不被破坏"
    );

    // 执行合法快照一键回滚：验证存档、配置、注册表 100% 恢复至历史状态，新增脏文件被清除，5 个标准子目录完好
    let restored_meta = service
        .restore_snapshot(&game.game_id, &clean_snap.snapshot_id)
        .unwrap();
    assert_eq!(restored_meta.snapshot_id, clean_snap.snapshot_id);

    assert_eq!(fs::read(&slot_file).unwrap(), original_save_bytes);
    assert_eq!(fs::read(&doc_cfg).unwrap(), original_doc_bytes);
    assert_eq!(fs::read(&reg_file).unwrap(), original_reg_bytes);
    assert!(
        !extra_junk.exists(),
        "快照创建之后新增的脏文件应在回滚后被干净移除"
    );

    for sub in SAVE_SUBDIR_NAMES {
        assert!(
            saves_dir.join(sub).is_dir(),
            "回滚后标准存档子目录 {sub} 骨架必须完好保留"
        );
    }
}

// =============================================================================
// 3. 测试零执行静态 PE `.rsrc` 图标与主色调提取（PNG 帧 / 32-bit DIB 帧 / 8-bit 调色板帧 / 系统 notepad.exe / 无图标降级）
// =============================================================================

#[test]
fn t03_zero_exec_pe_icon_and_theme_extraction_covers_png_dib_and_system_exe() {
    let env = TestSandboxEnv::new("pe_icons");

    // 3A. 构造同时包含 32x32 蓝色 DIB 帧与 256x256 珊瑚暖红内嵌 PNG 帧的合成 PE：
    // 验证提取器优先选择最高分辨率 256x256 PNG 帧，并准确算出暖红色系 #RRGGBB 主色调
    let mut small_blue_rgba = vec![0u8; 32 * 32 * 4];
    for px in small_blue_rgba.chunks_exact_mut(4) {
        px.copy_from_slice(&[30, 100, 230, 255]);
    }
    let dib_32_blue = build_32bit_bgra_dib(32, &small_blue_rgba);

    let mut hd_coral_rgba = vec![0u8; 256 * 256 * 4];
    for (idx, px) in hd_coral_rgba.chunks_exact_mut(4).enumerate() {
        // 混入少量透明边缘与纯黑纯白高光噪点，验证主色调算法抗干扰能力
        if idx % 17 == 0 {
            px.copy_from_slice(&[0, 0, 0, 0]);
        } else if idx % 29 == 0 {
            px.copy_from_slice(&[5, 5, 5, 255]); // 极端死黑
        } else if idx % 31 == 0 {
            px.copy_from_slice(&[252, 252, 252, 255]); // 极端纯白
        } else {
            px.copy_from_slice(&[235, 68, 90, 255]); // 珊瑚绯红主体
        }
    }
    let png_256_coral = encode_rgba_png_deflate(256, 256, &hd_coral_rgba).unwrap();

    let pe_png_path = env.staging_dir.join("CoralPngGame.exe");
    let pe_png_bytes = build_synthetic_pe64_with_icons(&[
        TestIconEntry {
            id: 1,
            width_byte: 32,
            height_byte: 32,
            bit_count: 32,
            payload: dib_32_blue,
        },
        TestIconEntry {
            id: 2,
            width_byte: 0, // 0 表示 256px
            height_byte: 0,
            bit_count: 32,
            payload: png_256_coral,
        },
    ]);
    fs::write(&pe_png_path, pe_png_bytes).unwrap();

    let vis_png = extract_exe_visuals(&pe_png_path).unwrap();
    let png_raw = BASE64_STANDARD
        .decode(
            vis_png
                .icon_png_base64
                .as_ref()
                .expect("应提取出 PNG Base64"),
        )
        .unwrap();
    assert_eq!(&png_raw[0..8], &PNG_SIGNATURE);
    let (decoded_w, decoded_h, _) =
        decode_png_to_rgba(&png_raw).expect("提取的 PNG 必须可完整解码");
    assert_eq!(
        (decoded_w, decoded_h),
        (256, 256),
        "必须选中最高分辨率 256x256 帧"
    );

    let [r_coral, g_coral, b_coral] =
        parse_hex_rgb(vis_png.theme_color_hex.as_deref().expect("应提取出主色调"));
    assert!(
        r_coral > g_coral + 40 && r_coral > b_coral + 30,
        "珊瑚红图标提取的主色应以红色通道占主导，实际：{:?}",
        vis_png.theme_color_hex
    );

    // 3B. 构造纯 48x48 32-bit BGRA DIB 图标帧（青翠绿主色）的合成 PE：
    // 验证 DIB -> RGBA -> flate2 标准 PNG Base64 转码闭环
    let mut dib_48_rgba = vec![0u8; 48 * 48 * 4];
    for y in 0..48usize {
        for x in 0..48usize {
            let dst = (y * 48 + x) * 4;
            if x < 4 || y < 4 || x >= 44 || y >= 44 {
                dib_48_rgba[dst..dst + 4].copy_from_slice(&[0, 0, 0, 0]);
            } else {
                dib_48_rgba[dst..dst + 4].copy_from_slice(&[24, 196, 152, 255]); // 翠青色
            }
        }
    }
    let pe_dib32_path = env.staging_dir.join("EmeraldDibGame.exe");
    let pe_dib32_bytes = build_synthetic_pe64_with_icons(&[TestIconEntry {
        id: 10,
        width_byte: 48,
        height_byte: 48,
        bit_count: 32,
        payload: build_32bit_bgra_dib(48, &dib_48_rgba),
    }]);
    fs::write(&pe_dib32_path, &pe_dib32_bytes).unwrap();

    let vis_dib32 = extract_exe_visuals(&pe_dib32_path).unwrap();
    let dib_png_raw = BASE64_STANDARD
        .decode(
            vis_dib32
                .icon_png_base64
                .as_ref()
                .expect("32-bit DIB 应转码为 PNG Base64"),
        )
        .unwrap();
    assert_eq!(&dib_png_raw[0..8], &PNG_SIGNATURE);
    let (w48, h48, redecoded_rgba) =
        decode_png_to_rgba(&dib_png_raw).expect("flate2 编码后的 PNG 必须合法可解");
    assert_eq!((w48, h48), (48, 48));
    // 校验边角透明像素与中心翠青像素均精准还原
    assert_eq!(redecoded_rgba[3], 0, "左上角应保持全透明");
    let center_idx = (24 * 48 + 24) * 4;
    assert_eq!(
        &redecoded_rgba[center_idx..center_idx + 4],
        &[24, 196, 152, 255]
    );
    let [r_em, g_em, _b_em] = parse_hex_rgb(
        vis_dib32
            .theme_color_hex
            .as_deref()
            .expect("应提取出主色调"),
    );
    assert!(
        g_em > r_em + 40,
        "翠青图标主色绿色通道应显著高于红色通道，实际：{:?}",
        vis_dib32.theme_color_hex
    );

    // 3C. 构造老游戏常见的 32x32 8-bit 256 色调色板 + AND 掩码 DIB 图标 PE（电光蓝主色）
    let pe_dib8_path = env.staging_dir.join("RetroPaletteGame.exe");
    let pe_dib8_bytes = build_synthetic_pe64_with_icons(&[TestIconEntry {
        id: 7,
        width_byte: 32,
        height_byte: 32,
        bit_count: 8,
        payload: build_8bit_palette_dib(32, [45, 115, 240]),
    }]);
    fs::write(&pe_dib8_path, pe_dib8_bytes).unwrap();

    let vis_dib8 = extract_exe_visuals(&pe_dib8_path).unwrap();
    assert!(vis_dib8.icon_png_base64.is_some());
    let [r_bl, _g_bl, b_bl] =
        parse_hex_rgb(vis_dib8.theme_color_hex.as_deref().expect("8-bit 图标主色"));
    assert!(b_bl > r_bl + 40);

    // 3D. 只读零执行测试本机真实 Windows 系统 PE（优先 notepad.exe / regedit.exe / explorer.exe）
    for sys_candidate in [
        r"C:\Windows\System32\notepad.exe",
        r"C:\Windows\regedit.exe",
        r"C:\Windows\explorer.exe",
    ] {
        let p = Path::new(sys_candidate);
        if p.is_file() {
            let sys_vis = extract_exe_visuals(p).expect("只读解析系统 PE 不应报错");
            if let Some(b64) = sys_vis.icon_png_base64 {
                let raw = BASE64_STANDARD.decode(b64).unwrap();
                assert_eq!(&raw[0..8], &PNG_SIGNATURE);
                let theme = sys_vis.theme_color_hex.expect("含图标的系统 PE 应生成主色");
                let _ = parse_hex_rgb(&theme);
                break;
            }
        }
    }

    // 3E. 无图标资源的空壳文件优雅返回 None，绝不报错
    let no_icon_path = env.staging_dir.join("PlainNoIcon.exe");
    fs::write(&no_icon_path, b"MZ_WITHOUT_VALID_RESOURCE_DIRECTORY").unwrap();
    let vis_none = extract_exe_visuals(&no_icon_path).unwrap();
    assert!(vis_none.icon_png_base64.is_none());
    assert!(vis_none.theme_color_hex.is_none());
}

// =============================================================================
// 4. 测试老版 RPG Maker Game.ini / RPG_RT.ini 多编码精简裸包与完整包识别 + 入库自动提取 + refresh_game_visuals
// =============================================================================

#[test]
fn t04_rpg_maker_multicodec_rtp_detection_import_auto_extract_and_refresh_visuals() {
    let env = TestSandboxEnv::new("rtp_visuals");
    let provider = Arc::new(ControllableMockProvider::new(false));
    let clock = Arc::new(MonotonicFakeClock::new(10));
    let service = env.create_service(provider, clock);

    // 4A. Shift-JIS 原始双字节编码的 Game.ini（含日文标题字节 + RTP=RPGVXAce，且缺失本地 RTP 素材）-> 识别为 RpgMakerVxAce 裸包
    let vxace_bare_dir = env.staging_dir.join("ShiftJisVxAceBare");
    fs::create_dir_all(&vxace_bare_dir).unwrap();
    // 先放无图标占位 .exe 测试后续 refresh_game_visuals 升级替换
    fs::write(vxace_bare_dir.join("Game.exe"), b"PLACEHOLDER_NO_ICON").unwrap();

    // 构造含真实 Shift-JIS 双字节序列（\x96\x82\x96\x40\x82\xCC\x96\xE9 = "魔法の夜"）的原始字节流
    let mut sjis_ini = Vec::new();
    sjis_ini.extend_from_slice(b"[Game]\r\nLibrary=System\\RGSS301.dll\r\nTitle=");
    sjis_ini.extend_from_slice(&[0x96, 0x82, 0x96, 0x40, 0x82, 0xCC, 0x96, 0xE9]);
    sjis_ini.extend_from_slice(b"\r\nRTP=RPGVXAce\r\n");
    fs::write(vxace_bare_dir.join("Game.ini"), &sjis_ini).unwrap();

    let imported = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: vxace_bare_dir.to_string_lossy().into_owned(),
            title: "Shift-JIS 裸包测试".to_string(),
            exe_relative_path: "Game.exe".to_string(),
            storage_mode: "externalReference".to_string(),
            policy: SandboxPolicy::default(),
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();

    assert_eq!(imported.detected_rtp, Some(RtpKind::RpgMakerVxAce));
    assert!(imported.icon_png_base64.is_none());
    assert!(imported.theme_color_hex.is_none());

    // 现在为该游戏写入带高清 PNG 图标的 PE，并补齐本地完整 RTP 核心素材目录，调用 refresh_game_visuals 验证动态刷新！
    let mut icon_rgba = vec![0u8; 64 * 64 * 4];
    for px in icon_rgba.chunks_exact_mut(4) {
        px.copy_from_slice(&[168, 85, 247, 255]); // 紫晶色
    }
    let png_64 = encode_rgba_png_deflate(64, 64, &icon_rgba).unwrap();
    let pe_with_purple_icon = build_synthetic_pe64_with_icons(&[TestIconEntry {
        id: 1,
        width_byte: 64,
        height_byte: 64,
        bit_count: 32,
        payload: png_64,
    }]);
    fs::write(vxace_bare_dir.join("Game.exe"), pe_with_purple_icon).unwrap();

    // 模拟作者/补丁已将 VXAce 核心 RTP 素材完整拷入游戏本地目录
    for rel_file in [
        r"Graphics\System\Window.png",
        r"Graphics\Characters\Actor1.png",
        r"Audio\BGM\Theme1.ogg",
        r"Audio\SE\Cursor1.ogg",
    ] {
        let p = vxace_bare_dir.join(rel_file);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"ASSET_DATA").unwrap();
    }

    let refreshed = service.refresh_game_visuals(&imported.game_id).unwrap();
    assert!(
        refreshed.icon_png_base64.is_some(),
        "refresh_game_visuals 应提取到新替换的 .exe 高清图标"
    );
    assert!(refreshed.theme_color_hex.is_some());
    assert_eq!(
        refreshed.detected_rtp, None,
        "补齐本地完整 RTP 素材后应自动解除裸包 RTP 缺失标记"
    );

    // 4B. 测试入库时直接提取 .exe 图标 + GBK 编码 RMXP `RTP1=Standard` 裸包识别
    let xp_gbk_dir = env.staging_dir.join("GbkXpBare");
    fs::create_dir_all(&xp_gbk_dir).unwrap();
    fs::write(
        xp_gbk_dir.join("Game.exe"),
        fs::read(vxace_bare_dir.join("Game.exe")).unwrap(),
    )
    .unwrap();
    // 含 GBK 原始字节（\xBB\xC3\xCF\xEB\xC2\xBC = "幻想录"）
    let mut gbk_ini = Vec::new();
    gbk_ini.extend_from_slice(b"[Game]\r\nTitle=");
    gbk_ini.extend_from_slice(&[0xBB, 0xC3, 0xCF, 0xEB, 0xC2, 0xBC]);
    gbk_ini.extend_from_slice(b"\r\nRTP1=Standard\r\nRTP2=\r\nRTP3=\r\n");
    fs::write(xp_gbk_dir.join("Game.ini"), &gbk_ini).unwrap();

    let xp_imported = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: xp_gbk_dir.to_string_lossy().into_owned(),
            title: "GBK XP 裸包".to_string(),
            exe_relative_path: "Game.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy::default(),
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();
    assert_eq!(xp_imported.detected_rtp, Some(RtpKind::RpgMakerXp));
    assert!(
        xp_imported.icon_png_base64.is_some(),
        "import_game_folder 入库时必须自动填入 icon_png_base64"
    );
    assert!(
        xp_imported.theme_color_hex.is_some(),
        "import_game_folder 入库时必须自动填入 theme_color_hex"
    );

    // 4C. 测试 UTF-16LE BOM `Game.ini` (`RTP=RPGVX`) 与显式空 `RTP=` 独立完整包
    let vx_utf16_dir = env.staging_dir.join("Utf16VxBare");
    fs::create_dir_all(&vx_utf16_dir).unwrap();
    fs::write(vx_utf16_dir.join("Game.exe"), b"DUMMY").unwrap();
    let utf16_text = "[Game]\r\nTitle=VX作品\r\nRTP=RPGVX\r\n";
    let mut utf16_bytes = vec![0xFF, 0xFE];
    for u in utf16_text.encode_utf16() {
        utf16_bytes.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(vx_utf16_dir.join("Game.ini"), utf16_bytes).unwrap();
    let scan_vx = service
        .scan_folder_candidates(&vx_utf16_dir.to_string_lossy())
        .unwrap();
    assert_eq!(scan_vx.detected_rtp, Some(RtpKind::RpgMakerVx));

    fs::write(
        vx_utf16_dir.join("Game.ini"),
        "[Game]\r\nTitle=Standalone\r\nRTP=\r\n",
    )
    .unwrap();
    let scan_standalone = service
        .scan_folder_candidates(&vx_utf16_dir.to_string_lossy())
        .unwrap();
    assert_eq!(scan_standalone.detected_rtp, None);

    // 4D. 测试 RPG_RT.ini（RM2000 / RM2003 裸包与 FullPackageFlag=1 完整包）
    let rm2k3_dir = env.staging_dir.join("Rm2003Check");
    fs::create_dir_all(&rm2k3_dir).unwrap();
    fs::write(rm2k3_dir.join("RPG_RT.exe"), b"DUMMY").unwrap();
    fs::write(
        rm2k3_dir.join("RPG_RT.ini"),
        "[RPG_RT]\r\nGameTitle=Rm2003Legend\r\nFullPackageFlag=0\r\n",
    )
    .unwrap();
    assert_eq!(
        service
            .scan_folder_candidates(&rm2k3_dir.to_string_lossy())
            .unwrap()
            .detected_rtp,
        Some(RtpKind::RpgMaker2003)
    );

    fs::write(
        rm2k3_dir.join("RPG_RT.ini"),
        "[RPG_RT]\r\nGameTitle=Rm2003Legend\r\nFullPackageFlag=1\r\n",
    )
    .unwrap();
    assert_eq!(
        service
            .scan_folder_candidates(&rm2k3_dir.to_string_lossy())
            .unwrap()
            .detected_rtp,
        None
    );
}

// =============================================================================
// 5. 旧快照仓逐项幂等迁移、冲突中止阻断启动与列表不吞错验收
// =============================================================================

#[test]
fn t05_legacy_snapshot_migration_idempotent_conflict_and_launch_block() {
    let env = TestSandboxEnv::new("legacy-migrate");
    let provider = Arc::new(ControllableMockProvider::new(false));
    let clock = Arc::new(MonotonicFakeClock::new(20));
    let service = env.create_service(provider, clock);

    let src_dir = env.staging_dir.join("LegacySnapGame");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("Game.exe"), b"DUMMY_EXE").unwrap();

    let game = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: src_dir.to_string_lossy().into_owned(),
            title: "旧快照迁移作".to_string(),
            exe_relative_path: "Game.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy {
                auto_snapshot_on_exit: false,
                ..SandboxPolicy::default()
            },
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();

    let vault = VaultLayout::new(&env.vault_dir).unwrap();
    let legacy_dir = vault.legacy_game_snapshots_dir(&game.game_id).unwrap();
    let new_dir = vault.game_snapshots_dir(&game.game_id).unwrap();

    // 场景 A：构造旧目录内两份快照，其中 snap_old_1.zip 已提前以一致内容落盘新目录（模拟上次半途中断续迁）
    fs::create_dir_all(&legacy_dir).unwrap();
    let zip1_bytes = build_raw_stored_zip(&[("Saves/SavedGames/slot1.sav", b"OLD_SAVE_1")]);
    let zip2_bytes = build_raw_stored_zip(&[("Saves/SavedGames/slot2.sav", b"OLD_SAVE_2")]);
    fs::write(legacy_dir.join("snap_old_1.zip"), &zip1_bytes).unwrap();
    fs::write(legacy_dir.join("snap_old_2.zip"), &zip2_bytes).unwrap();
    fs::write(new_dir.join("snap_old_1.zip"), &zip1_bytes).unwrap();

    // 调用 list_snapshots 触发幂等迁移
    let _ = service.list_snapshots(&game.game_id).unwrap();
    assert!(
        !legacy_dir.exists(),
        "旧版 Profiles/<GameID>/Snapshots 迁完后必须被彻底删除"
    );
    assert_eq!(
        fs::read(new_dir.join("snap_old_1.zip")).unwrap(),
        zip1_bytes
    );
    assert_eq!(
        fs::read(new_dir.join("snap_old_2.zip")).unwrap(),
        zip2_bytes
    );

    // 再次触发迁移严格幂等返回 0
    assert_eq!(
        migrate_legacy_snapshots_if_needed(&vault, &game.game_id).unwrap(),
        0
    );

    // 场景 B：构造同名不同内容冲突，验证 list_snapshots 绝不静默吞错、launch_game 明确阻止启动，且两份文件完好无损
    fs::create_dir_all(&legacy_dir).unwrap();
    let conflict_legacy_bytes =
        build_raw_stored_zip(&[("Saves/SavedGames/slot1.sav", b"CONFLICT_FROM_LEGACY")]);
    fs::write(legacy_dir.join("snap_old_1.zip"), &conflict_legacy_bytes).unwrap();

    let list_err = service
        .list_snapshots(&game.game_id)
        .expect_err("旧快照迁移冲突时 list_snapshots 绝不能静默吞错");
    assert!(list_err.contains("冲突"));

    let launch_err = service
        .launch_game(&game.game_id, None)
        .expect_err("存在未迁完且冲突的旧快照目录时 launch_game 必须报错阻止启动");
    assert!(launch_err.contains("冲突"));

    // 冲突发生后，源和目标文件均必须保持原样绝不覆盖或丢失
    assert_eq!(
        fs::read(new_dir.join("snap_old_1.zip")).unwrap(),
        zip1_bytes
    );
    assert_eq!(
        fs::read(legacy_dir.join("snap_old_1.zip")).unwrap(),
        conflict_legacy_bytes
    );

    // 已登记的旧快照即使仅有一份，也必须在打开失败或摘要不匹配时阻止列表和启动。
    fs::remove_file(legacy_dir.join("snap_old_1.zip")).unwrap();
    let registered = service.create_manual_snapshot(&game.game_id, None).unwrap();
    let destination = new_dir.join(&registered.file_name);
    let legacy = legacy_dir.join(&registered.file_name);
    let original_hash = compute_file_sha256(&destination).unwrap();
    fs::create_dir_all(&legacy_dir).unwrap();
    fs::rename(&destination, &legacy).unwrap();
    let locked = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&legacy)
        .unwrap();
    let err = service.list_snapshots(&game.game_id).unwrap_err();
    assert!(
        err.contains("已登记的旧快照") && err.contains("打开存档文件"),
        "{err}"
    );
    drop(locked);
    assert_eq!(compute_file_sha256(&legacy).unwrap(), original_hash);
    assert!(!destination.exists());

    fs::write(&legacy, &conflict_legacy_bytes).unwrap();
    for err in [
        service.list_snapshots(&game.game_id).unwrap_err(),
        service.launch_game(&game.game_id, None).unwrap_err(),
    ] {
        assert!(
            err.contains("已登记的旧快照") && err.contains("SHA-256"),
            "{err}"
        );
    }
    assert_eq!(fs::read(legacy).unwrap(), conflict_legacy_bytes);
    assert!(!destination.exists());
}

// =============================================================================
// 6. SQLite snapshots.sha256 平滑迁移、历史空摘要兼容与篡改快照同句柄拦截验收
// =============================================================================

#[test]
fn legacy_migration_preserves_registered_and_preflighted_snapshots_only() {
    let env = TestSandboxEnv::new("legacy-filter");
    let service = env.create_service(
        Arc::new(ControllableMockProvider::new(false)),
        Arc::new(MonotonicFakeClock::new(20)),
    );
    let source = env.staging_dir.join("LegacyFilterGame");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("Game.exe"), b"mock game").unwrap();
    let game = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: source.to_string_lossy().into_owned(),
            title: "旧快照预检".into(),
            exe_relative_path: "Game.exe".into(),
            storage_mode: "managedInVault".into(),
            policy: SandboxPolicy::default(),
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();
    let vault = VaultLayout::new(&env.vault_dir).unwrap();
    let legacy = vault.legacy_game_snapshots_dir(&game.game_id).unwrap();
    let host = vault.game_snapshots_dir(&game.game_id).unwrap();
    fs::create_dir(&legacy).unwrap();

    // 模拟老库只记录文件名，快照仍位于旧仓且含有老格式允许保存的脚本条目。
    let mut db = VaultDb::open(vault.db_path()).unwrap();
    let older = build_raw_stored_zip(&[("Saves/old.js", b"fixture")]);
    let registered = SnapshotMeta {
        snapshot_id: "snap_registered".into(),
        game_id: game.game_id.clone(),
        kind: SnapshotKind::Manual,
        note: Some("旧库记录".into()),
        file_name: "snap_registered.zip".into(),
        size_bytes: older.len() as u64,
        created_at: "2026-01-01T00:00:00Z".into(),
    };
    db.insert_snapshot(&registered).unwrap();
    fs::write(legacy.join(&registered.file_name), &older).unwrap();

    let clean = build_raw_stored_zip(&[("Saves/Documents/slot.sav", b"fixture-save")]);
    fs::write(legacy.join("orphan.ZIP"), &clean).unwrap();
    let mut bad_crc = clean.clone();
    bad_crc[30 + "Saves/Documents/slot.sav".len()] ^= 1;
    let mut rejected = vec![
        ("left.exe", b"fixture".to_vec()),
        ("left.bat", b"fixture".to_vec()),
        ("left.ps1", b"fixture".to_vec()),
        ("left.txt", b"fixture".to_vec()),
        ("broken.zip", b"fixture".to_vec()),
        ("bad_crc.zip", bad_crc),
        (
            "wrong_layout.zip",
            build_raw_stored_zip(&[("payload.dat", b"fixture")]),
        ),
        (
            "unsafe_entry.zip",
            build_raw_stored_zip(&[("Saves/left.exe", b"fixture")]),
        ),
    ];
    for (name, path) in [
        ("root_saves.zip", "Saves"),
        ("root_registry.zip", "Registry"),
        ("root_game_local.zip", "GameLocal"),
        ("documents_as_file.zip", "Saves/Documents"),
        ("saved_games_as_file.zip", "sAvEs/savedgames"),
        ("roaming_as_file.zip", "Saves/AppData_Roaming"),
        ("local_as_file.zip", "Saves/AppData_Local"),
        ("local_low_as_file.zip", "Saves/AppData_LocalLow"),
    ] {
        rejected.push((name, build_raw_stored_zip(&[(path, b"fixture")])));
    }
    for (name, bytes) in &rejected {
        fs::write(legacy.join(name), bytes).unwrap();
    }

    assert_eq!(
        migrate_legacy_snapshots_if_needed(&vault, &game.game_id).unwrap(),
        2
    );
    assert_eq!(fs::read(host.join(&registered.file_name)).unwrap(), older);
    assert_eq!(fs::read(host.join("orphan.ZIP")).unwrap(), clean);
    assert_eq!(service.list_snapshots(&game.game_id).unwrap(), [registered]);
    assert_eq!(
        migrate_legacy_snapshots_if_needed(&vault, &game.game_id).unwrap(),
        0
    );
    assert_eq!(fs::read_dir(&host).unwrap().count(), 2);
    assert_eq!(fs::read_dir(&legacy).unwrap().count(), rejected.len());
    for (name, bytes) in rejected {
        assert_eq!(fs::read(legacy.join(name)).unwrap(), bytes);
        assert!(!host.join(name).exists());
    }
    let alert = service.scan_game_sentinel(&game.game_id).unwrap().unwrap();
    let paths: Vec<_> = alert
        .entries
        .iter()
        .map(|entry| entry.relative_path.as_str())
        .collect();
    assert_eq!(
        paths,
        [
            "Snapshots/left.bat",
            "Snapshots/left.exe",
            "Snapshots/left.ps1"
        ]
    );
}

#[test]
fn t06_sqlite_sha256_migration_and_tampered_snapshot_rejection() {
    let env = TestSandboxEnv::new("sha256-lock");
    let provider = Arc::new(ControllableMockProvider::new(false));
    let clock = Arc::new(MonotonicFakeClock::new(20));
    let service = env.create_service(provider, clock);

    let src_dir = env.staging_dir.join("Sha256Game");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("Game.exe"), b"DUMMY_EXE").unwrap();

    // 1. 先手工创建一个不含 sha256 列的 v1.0.0 旧版 SQLite 表结构，验证 VaultDb::open 平滑 ALTER TABLE 迁移
    let vault = VaultLayout::new(&env.vault_dir).unwrap();
    vault.ensure_vault_dirs().unwrap();
    {
        let raw_conn = rusqlite::Connection::open(vault.db_path()).unwrap();
        raw_conn
            .execute_batch(
                "CREATE TABLE games (
                    game_id              TEXT PRIMARY KEY,
                    serial_code          TEXT NOT NULL UNIQUE,
                    title                TEXT NOT NULL,
                    storage_mode_json    TEXT NOT NULL,
                    exe_relative_path    TEXT NOT NULL,
                    cover_image_path     TEXT,
                    icon_png_base64      TEXT,
                    theme_color_hex      TEXT,
                    tags_json            TEXT NOT NULL,
                    is_favorite          INTEGER NOT NULL DEFAULT 0,
                    policy_json          TEXT NOT NULL,
                    detected_rtp_json    TEXT,
                    total_play_seconds   INTEGER NOT NULL DEFAULT 0,
                    last_played_at       TEXT,
                    created_at           TEXT NOT NULL,
                    security_status_json TEXT NOT NULL
                );
                CREATE TABLE snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    game_id     TEXT NOT NULL,
                    kind        TEXT NOT NULL,
                    note        TEXT,
                    file_name   TEXT NOT NULL,
                    size_bytes  INTEGER NOT NULL DEFAULT 0,
                    created_at  TEXT NOT NULL,
                    FOREIGN KEY (game_id) REFERENCES games(game_id) ON DELETE CASCADE
                );",
            )
            .unwrap();
    }

    // 导入游戏会自动经 VaultDb::open_in_vault 执行幂等 ALTER TABLE 补齐 sha256 列
    let game = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: src_dir.to_string_lossy().into_owned(),
            title: "SHA256 防篡改作".to_string(),
            exe_relative_path: "Game.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy {
                auto_snapshot_on_exit: false,
                ..SandboxPolicy::default()
            },
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();

    let saves_dir = vault.saves_dir(&game.game_id).unwrap();
    let snapshots_dir = vault.game_snapshots_dir(&game.game_id).unwrap();
    let slot_file = saves_dir.join(r"SavedGames\slot.sav");
    fs::write(&slot_file, b"CLEAN_V1_SAVE").unwrap();

    // 2. 插入一条历史无摘要（sha256 == ""）旧快照记录，验证向后兼容放行回滚
    let legacy_snap_id = "snap_legacy_empty_sha";
    let legacy_zip_path = snapshots_dir.join(format!("{legacy_snap_id}.zip"));
    fs::write(
        &legacy_zip_path,
        build_raw_stored_zip(&[("Saves/SavedGames/slot.sav", b"LEGACY_V0_SAVE")]),
    )
    .unwrap();
    {
        let mut db = VaultDb::open(vault.db_path()).unwrap();
        db.insert_snapshot(&SnapshotMeta {
            snapshot_id: legacy_snap_id.to_string(),
            game_id: game.game_id.clone(),
            kind: SnapshotKind::Manual,
            note: Some("旧版历史无摘要快照".to_string()),
            file_name: format!("{legacy_snap_id}.zip"),
            size_bytes: fs::metadata(&legacy_zip_path).unwrap().len(),
            created_at: "2026-11-26T00:00:00.000Z".to_string(),
        })
        .unwrap();
        let (_, stored_sha) = db
            .get_snapshot_with_sha256(&game.game_id, legacy_snap_id)
            .unwrap()
            .unwrap();
        assert!(stored_sha.is_empty());
    }
    service
        .restore_snapshot(&game.game_id, legacy_snap_id)
        .expect("历史空摘要快照应向后兼容放行回滚");
    assert_eq!(fs::read(&slot_file).unwrap(), b"LEGACY_V0_SAVE");

    // 3. 创建新快照，验证数据库已写入精确 64 位 SHA-256
    fs::write(&slot_file, b"SIGNED_V2_SAVE").unwrap();
    let signed_snap = service
        .create_manual_snapshot(&game.game_id, Some("带 SHA256 校验快照".to_string()))
        .unwrap();
    {
        let db = VaultDb::open(vault.db_path()).unwrap();
        let (_, sha) = db
            .get_snapshot_with_sha256(&game.game_id, &signed_snap.snapshot_id)
            .unwrap()
            .unwrap();
        assert_eq!(sha.len(), 64, "新快照必须在 SQLite 落库 64 位 SHA-256 摘要");
        assert!(sha.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    // 修改当前存档，然后恶意将磁盘上已落库快照 ZIP 替换为另一份结构完全合法但内容不同的 ZIP（绕不过 SHA-256！）
    fs::write(&slot_file, b"CURRENT_UNTOUCHED_SAVE").unwrap();
    let signed_zip_path = snapshots_dir.join(&signed_snap.file_name);
    fs::write(
        &signed_zip_path,
        build_raw_stored_zip(&[("Saves/SavedGames/slot.sav", b"TAMPERED_REPLACEMENT_SAVE")]),
    )
    .unwrap();

    let restore_err = service
        .restore_snapshot(&game.game_id, &signed_snap.snapshot_id)
        .expect_err("被篡改的快照在同句柄 SHA-256 核验阶段必须被拦截拒绝回滚");
    assert!(restore_err.contains("SHA-256"));
    assert_eq!(
        fs::read(&slot_file).unwrap(),
        b"CURRENT_UNTOUCHED_SAVE",
        "校验失败拒绝回滚后当前存档必须毫发无损"
    );

    let alert_rb_err = service
        .rollback_alert_to_clean_snapshot(&game.game_id, Some(&signed_snap.snapshot_id))
        .expect_err("告警回滚显式指定被篡改快照时同样必须被 SHA-256 拦截");
    assert!(alert_rb_err.contains("SHA-256"));
    assert_eq!(fs::read(&slot_file).unwrap(), b"CURRENT_UNTOUCHED_SAVE");
}

// =============================================================================
// 7. 宿主机 ZIP 条目总数上限（MAX_ZIP_ENTRIES = 20_000）打包前置中止与解压拦截验收
// =============================================================================

#[test]
fn snapshot_crc_matching_eocd_and_nested_save_round_trip() {
    let env = TestSandboxEnv::new("zip-crc");
    let service = env.create_service(
        Arc::new(ControllableMockProvider::new(false)),
        Arc::new(MonotonicFakeClock::new(0)),
    );
    let src = env.staging_dir.join("CrcGame");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("Game.exe"), b"DUMMY_EXE").unwrap();
    let game = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: src.to_string_lossy().into_owned(),
            title: "CRC32 快照回归".into(),
            exe_relative_path: "Game.exe".into(),
            storage_mode: "managedInVault".into(),
            policy: SandboxPolicy::default(),
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();
    let vault = VaultLayout::new(&env.vault_dir).unwrap();
    let slot = vault.saves_dir(&game.game_id).unwrap().join("slot.sav");
    let payload = [0x93, 0x4f, 0xb0, 0x9e];
    fs::write(&slot, payload).unwrap();
    let renpy_save = slot.with_file_name("1-1-LT1.save");
    let nested = build_raw_stored_zip(&[("extra_info", b"chapter-1")]);
    fs::write(&renpy_save, &nested).unwrap();

    let snapshot = service.create_manual_snapshot(&game.game_id, None).unwrap();
    let zip_path = vault
        .game_snapshots_dir(&game.game_id)
        .unwrap()
        .join(&snapshot.file_name);
    let mut archive = zip::ZipArchive::new(fs::File::open(&zip_path).unwrap()).unwrap();
    assert_eq!(
        archive.by_name("Saves/slot.sav").unwrap().crc32(),
        0x0605_4b50
    );
    drop(archive);
    assert!(inspect_snapshot_zip_is_clean(&zip_path).unwrap());
    fs::write(&slot, b"CURRENT").unwrap();
    fs::remove_file(&renpy_save).unwrap();
    service
        .restore_snapshot(&game.game_id, &snapshot.snapshot_id)
        .unwrap();
    assert_eq!(fs::read(&slot).unwrap(), payload);
    assert_eq!(fs::read(&renpy_save).unwrap(), nested);

    // 中央目录条目注释可以包含 EOCD 签名，哨兵和回滚仍读取末尾 EOCD 对应的目录。
    let mut commented = build_raw_stored_zip(&[("Saves/slot.sav", b"OTHER")]);
    let terminal = commented.len() - 22;
    let cd_start =
        u32::from_le_bytes(commented[terminal + 16..terminal + 20].try_into().unwrap()) as usize;
    let comment = b"PK\x05\x06 entry comment";
    commented[cd_start + 32..cd_start + 34].copy_from_slice(&(comment.len() as u16).to_le_bytes());
    let cd_size = (terminal - cd_start + comment.len()) as u32;
    commented[terminal + 12..terminal + 16].copy_from_slice(&cd_size.to_le_bytes());
    commented.splice(terminal..terminal, comment.iter().copied());
    let commented_path = env.staging_dir.join("commented.zip");
    fs::write(&commented_path, commented).unwrap();
    assert!(inspect_snapshot_zip_is_clean(&commented_path).unwrap());
    restore_snapshot_zip_to_profile(&vault, &game.game_id, &commented_path).unwrap();
    assert_eq!(fs::read(&slot).unwrap(), b"OTHER");
}

#[test]
fn t07_zip_entry_limit_20000_blocks_pack_before_prune_and_blocks_restore() {
    let env = TestSandboxEnv::new("zip-limit");
    let provider = Arc::new(ControllableMockProvider::new(false));
    let clock = Arc::new(MonotonicFakeClock::new(10));
    let service = env.create_service(provider, clock);

    let src_dir = env.staging_dir.join("ZipLimitGame");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("Game.exe"), b"DUMMY_EXE").unwrap();

    let game = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: src_dir.to_string_lossy().into_owned(),
            title: "ZIP 预算防爆作".to_string(),
            exe_relative_path: "Game.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy {
                auto_snapshot_on_exit: false,
                ..SandboxPolicy::default()
            },
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();

    let vault = VaultLayout::new(&env.vault_dir).unwrap();
    let saves_dir = vault.saves_dir(&game.game_id).unwrap();
    let snapshots_dir = vault.game_snapshots_dir(&game.game_id).unwrap();

    // 1. 解压端真实 MAX_ZIP_ENTRIES + 1 (20_001) 条目拦截测试
    let mut entry_names: Vec<String> = Vec::with_capacity(MAX_ZIP_ENTRIES + 1);
    for i in 0..=MAX_ZIP_ENTRIES {
        entry_names.push(format!("Saves/SavedGames/f_{i:05}.sav"));
    }
    let raw_entries: Vec<(&str, &[u8])> =
        entry_names.iter().map(|s| (s.as_str(), &b""[..])).collect();
    let bomb_zip_path = env.staging_dir.join("too_many_entries_20001.zip");
    fs::write(&bomb_zip_path, build_raw_stored_zip(&raw_entries)).unwrap();

    let restore_err = restore_snapshot_zip_to_profile(&vault, &game.game_id, &bomb_zip_path)
        .expect_err("超过 MAX_ZIP_ENTRIES (20_000) 条目的快照 ZIP 必须在解压前被拦截");
    assert!(
        restore_err.contains("20000") || restore_err.contains("条目总数"),
        "错误信息应指出条目总数超限，实际：{restore_err}"
    );

    // 2. 打包端超限前置中止（落盘提交与淘汰旧 Auto 快照之前中止并清理临时 .part 文件）
    // 先创建满额 10 份 Auto 快照
    for idx in 1..=10 {
        fs::write(
            saves_dir.join(format!("SavedGames/slot_{idx:02}.sav")),
            format!("save-{idx}"),
        )
        .unwrap();
        service
            .create_auto_snapshot(&game.game_id, Some(format!("自动点 {idx}")))
            .unwrap();
    }
    let before_snaps = service.list_snapshots(&game.game_id).unwrap();
    assert_eq!(before_snaps.len(), 10);

    // 当前 Saves 下已有 10 个文件 + 空子目录，调用打包预算上限为 5 触发超限中止
    {
        let mut db = VaultDb::open(vault.db_path()).unwrap();
        let pack_err = create_snapshot_in_vault_with_entry_limit(
            &vault,
            &mut db,
            &game.game_id,
            SnapshotKind::Auto,
            Some("超限测试".to_string()),
            "2026-11-28T00:00:00.000Z".to_string(),
            5,
        )
        .expect_err("打包条目数超限时必须报错中止");
        assert!(pack_err.contains("条目总数"));
    }

    // 确认原有 10 份 Auto 快照一份未少，且 Snapshots 目录内无任何残留 tmp_*.part 文件
    let after_snaps = service.list_snapshots(&game.game_id).unwrap();
    assert_eq!(after_snaps.len(), 10);
    assert_eq!(
        after_snaps
            .iter()
            .map(|s| s.snapshot_id.as_str())
            .collect::<Vec<_>>(),
        before_snaps
            .iter()
            .map(|s| s.snapshot_id.as_str())
            .collect::<Vec<_>>(),
        "打包超限中止绝不能触发旧 Auto 快照淘汰"
    );
    let leftover_parts: Vec<_> = fs::read_dir(&snapshots_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
        .collect();
    assert!(
        leftover_parts.is_empty(),
        "打包中止后严禁残留临时 .part 文件"
    );

    // 3. 验证打包端遇 NTFS Junction 子目录时绝不跟随打包外部敏感文件，且遇 Saves 根目录为 Junction 时直接报错拒绝
    let external_secret_dir = env.staging_dir.join("external_secret_for_pack");
    fs::create_dir_all(&external_secret_dir).unwrap();
    fs::write(external_secret_dir.join("host_secret.txt"), b"TOP_SECRET").unwrap();

    let junction_inside_saves = saves_dir.join("Documents").join("linked_outside");
    let mk_out = std::process::Command::new("cmd.exe")
        .args([
            "/C",
            "mklink",
            "/J",
            &junction_inside_saves.to_string_lossy(),
            &external_secret_dir.to_string_lossy(),
        ])
        .output()
        .expect("创建测试用 Saves 内 Junction");
    assert!(mk_out.status.success());

    let err = service
        .create_manual_snapshot(&game.game_id, Some("目录联接拦截验证".to_string()))
        .unwrap_err();
    assert!(
        err.contains("重解析点") && err.contains("linked_outside"),
        "{err}"
    );
    assert_eq!(service.list_snapshots(&game.game_id).unwrap(), before_snaps);
    assert_eq!(
        fs::read_dir(&snapshots_dir).unwrap().count(),
        before_snaps.len()
    );
    assert_eq!(
        fs::read(external_secret_dir.join("host_secret.txt")).unwrap(),
        b"TOP_SECRET"
    );
    fs::remove_dir(&junction_inside_saves).unwrap();
    let safe_snap = service
        .create_manual_snapshot(&game.game_id, Some("移除目录联接后正常创建".to_string()))
        .unwrap();
    let zip_file = fs::File::open(snapshots_dir.join(&safe_snap.file_name)).unwrap();
    let mut archive = zip::ZipArchive::new(zip_file).unwrap();
    for i in 0..archive.len() {
        let name = archive.by_index(i).unwrap().name().to_string();
        assert!(
            !name.contains("host_secret.txt") && !name.contains("linked_outside"),
            "打包严禁跟随 NTFS Junction 纳入外部文件，意外条目：{name}"
        );
    }
}

// =============================================================================
// 8. 打包端共用单文件与累计字节预算（超限前置中止、不淘汰最旧可恢复自动快照）
// =============================================================================

#[test]
fn t08_snapshot_pack_enforces_entry_and_total_byte_budgets_before_prune() {
    let env = TestSandboxEnv::new("pack-byte-budget");
    let provider = Arc::new(ControllableMockProvider::new(false));
    let clock = Arc::new(MonotonicFakeClock::new(10));
    let service = env.create_service(provider, clock);

    let src_dir = env.staging_dir.join("ByteBudgetGame");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("Game.exe"), b"DUMMY_EXE").unwrap();

    let game = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: src_dir.to_string_lossy().into_owned(),
            title: "字节预算护栏作".to_string(),
            exe_relative_path: "Game.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy {
                auto_snapshot_on_exit: false,
                ..SandboxPolicy::default()
            },
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();

    let vault = VaultLayout::new(&env.vault_dir).unwrap();
    let saves_dir = vault.saves_dir(&game.game_id).unwrap();
    let snapshots_dir = vault.game_snapshots_dir(&game.game_id).unwrap();

    // 预置满额 10 份可恢复自动快照
    for idx in 1..=10 {
        fs::write(
            saves_dir.join("SavedGames/slot_main.sav"),
            format!("recoverable-auto-{idx:02}"),
        )
        .unwrap();
        service
            .create_auto_snapshot(&game.game_id, Some(format!("可恢复自动点 {idx}")))
            .unwrap();
    }
    let before_snaps = service.list_snapshots(&game.game_id).unwrap();
    assert_eq!(before_snaps.len(), 10);
    let oldest_snap = before_snaps.last().unwrap().clone();

    // 场景 A：单文件超预算（2048 B > max_entry_bytes = 1024 B，总预算 4096 B）
    let big_single = saves_dir.join("SavedGames/oversized_single.sav");
    fs::write(&big_single, vec![b'X'; 2048]).unwrap();
    {
        let mut db = VaultDb::open(vault.db_path()).unwrap();
        let err = create_snapshot_in_vault_with_limits(
            &vault,
            &mut db,
            &game.game_id,
            SnapshotKind::Auto,
            Some("单文件超预算测试".to_string()),
            "2026-11-28T01:00:00.000Z".to_string(),
            MAX_ZIP_ENTRIES,
            1024,
            4096,
        )
        .expect_err("单文件超出字节预算必须在落盘与淘汰前中止");
        assert!(err.contains("单文件上限"));
    }
    fs::remove_file(&big_single).unwrap();

    let after_single_snaps = service.list_snapshots(&game.game_id).unwrap();
    assert_eq!(
        after_single_snaps
            .iter()
            .map(|s| s.snapshot_id.as_str())
            .collect::<Vec<_>>(),
        before_snaps
            .iter()
            .map(|s| s.snapshot_id.as_str())
            .collect::<Vec<_>>(),
        "单文件超预算中止后原 10 份自动快照必须完好保留，绝不淘汰最旧快照"
    );

    // 场景 B：单文件均不超 1024 B，但 3 个 600 B 文件累计超 max_total_bytes = 1500 B
    for idx in 1..=3 {
        fs::write(
            saves_dir.join(format!("SavedGames/multi_{idx}.sav")),
            vec![b'M'; 600],
        )
        .unwrap();
    }
    {
        let mut db = VaultDb::open(vault.db_path()).unwrap();
        let err = create_snapshot_in_vault_with_limits(
            &vault,
            &mut db,
            &game.game_id,
            SnapshotKind::Auto,
            Some("多文件累计超预算测试".to_string()),
            "2026-11-28T02:00:00.000Z".to_string(),
            MAX_ZIP_ENTRIES,
            1024,
            1500,
        )
        .expect_err("多文件累计超出总字节预算必须在落盘与淘汰前中止");
        assert!(err.contains("总字节上限"));
    }

    let after_total_snaps = service.list_snapshots(&game.game_id).unwrap();
    assert_eq!(
        after_total_snaps
            .iter()
            .map(|s| s.snapshot_id.as_str())
            .collect::<Vec<_>>(),
        before_snaps
            .iter()
            .map(|s| s.snapshot_id.as_str())
            .collect::<Vec<_>>(),
        "多文件累计超总预算中止后原 10 份自动快照必须一份不少"
    );

    // 场景 C：数据条目预算充足，封口后的中央目录超预算。
    let mut db = VaultDb::open(vault.db_path()).unwrap();
    let err = create_snapshot_in_vault_with_zip_limits(
        &vault,
        &mut db,
        &game.game_id,
        SnapshotKind::Auto,
        None,
        "2026-11-28T03:00:00.000Z".to_string(),
        MAX_ZIP_ENTRIES,
        1024,
        4096,
        46,
    )
    .expect_err("中央目录超预算必须在提交和淘汰前中止");
    assert!(
        err.contains("中央目录体积") && err.contains("安全上限"),
        "{err}"
    );
    assert_eq!(service.list_snapshots(&game.game_id).unwrap(), before_snaps);
    assert_eq!(
        fs::read_dir(&snapshots_dir).unwrap().count(),
        before_snaps.len()
    );

    // 确认无任何 .part 临时文件残留，且最旧那份自动快照依然完整可回滚
    let leftover_parts: Vec<_> = fs::read_dir(&snapshots_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
        .collect();
    assert!(leftover_parts.is_empty());

    service
        .restore_snapshot(&game.game_id, &oldest_snap.snapshot_id)
        .expect("最旧可恢复自动快照应完好保留并成功回滚");
    assert_eq!(
        fs::read(saves_dir.join("SavedGames/slot_main.sav")).unwrap(),
        b"recoverable-auto-01"
    );
}

// =============================================================================
// 9. 同名重复记录 ZIP 泛洪前置预检（ZipArchive::len() 去重为 1，但回滚与哨兵入口在 ZipArchive::new 前直接拒绝）
// =============================================================================

#[test]
fn t09_duplicate_name_zip_flood_blocked_before_zip_archive_allocation() {
    let env = TestSandboxEnv::new("dup-zip-flood");
    let provider = Arc::new(ControllableMockProvider::new(false));
    let clock = Arc::new(MonotonicFakeClock::new(10));
    let service = env.create_service(provider, clock);

    let src_dir = env.staging_dir.join("DupFloodGame");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("Game.exe"), b"DUMMY_EXE").unwrap();

    let game = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: src_dir.to_string_lossy().into_owned(),
            title: "同名重复 ZIP 泛洪防护作".to_string(),
            exe_relative_path: "Game.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy {
                auto_snapshot_on_exit: false,
                ..SandboxPolicy::default()
            },
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();

    let vault = VaultLayout::new(&env.vault_dir).unwrap();

    // 构造包含 20,001 条同名记录 `Saves/SavedGames/same.sav` 的合法原始 ZIP 字节流
    let dup_entries: Vec<(&str, &[u8])> =
        vec![("Saves/SavedGames/same.sav", b""); MAX_ZIP_ENTRIES + 1];
    let dup_zip_bytes = build_raw_stored_zip(&dup_entries);
    let dup_zip_path = env.staging_dir.join("dup_name_20001.zip");
    fs::write(&dup_zip_path, &dup_zip_bytes).unwrap();

    // 实锤验证：若直接进入 zip::ZipArchive::new，其按文件名去重后的 len() 仅为 1（无法发现 20,001 条原始记录）
    let raw_archive_len = zip::ZipArchive::new(std::io::Cursor::new(&dup_zip_bytes))
        .unwrap()
        .len();
    assert_eq!(raw_archive_len, 1);

    // 1. 快照回滚入口必须在 ZipArchive::new 前直接拒绝
    let restore_err = restore_snapshot_zip_to_profile(&vault, &game.game_id, &dup_zip_path)
        .expect_err("20,001 条同名重复记录快照必须在 ZipArchive::new 前被预检拒绝");
    assert!(
        restore_err.contains("20000") && restore_err.contains("中央目录"),
        "回滚错误信息应指出中央目录超限：{restore_err}"
    );

    // 2. 哨兵静态审查入口必须在 ZipArchive::new 前直接拒绝
    let sentinel_err = inspect_snapshot_zip_is_clean(&dup_zip_path)
        .expect_err("哨兵审查 20,001 条同名重复记录快照必须在 ZipArchive::new 前被预检拒绝");
    assert!(
        sentinel_err.contains("20000") && sentinel_err.contains("中央目录"),
        "哨兵错误信息应指出中央目录超限：{sentinel_err}"
    );
}
#[test]
fn pe_icon_rejects_cumulative_over_budget_and_never_returns_truncated_png() {
    let mut bytes = encode_rgba_png_deflate(1, 1, &[255, 0, 0, 255]).unwrap();
    bytes.truncate(33);
    let frame = |id, bytes| TestIconEntry {
        id,
        width_byte: 1,
        height_byte: 1,
        bit_count: 32,
        payload: bytes,
    };
    let malformed = build_synthetic_pe64_with_icons(&[frame(1, bytes)]);
    let result = extract_visuals_from_pe_reader(&mut std::io::Cursor::new(malformed)).unwrap();
    assert!(result.icon_png_base64.is_none());
    assert!(result.theme_color_hex.is_none());

    let large = build_synthetic_pe64_with_icons(&[
        frame(1, vec![0; 11 * 1024 * 1024]),
        frame(2, vec![0; 11 * 1024 * 1024]),
        frame(3, vec![0; 11 * 1024 * 1024]),
    ]);
    let error = extract_visuals_from_pe_reader(&mut std::io::Cursor::new(large)).unwrap_err();
    assert!(error.contains("32 MiB"), "{error}");
}
