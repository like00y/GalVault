use super::*;

const SEVEN_ZIP: &[u8] = b"7z\xbc\xaf'\x1c";
const ZIP: &[u8] = b"PK\x03\x04";
const RAR4: &[u8] = b"Rar!\x1a\x07\x00";
const RAR5: &[u8] = b"Rar!\x1a\x07\x01\x00";

struct ScanDir(PathBuf);

impl ScanDir {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("galvault-nested-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        Self(normalize_host_path(&root).unwrap())
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for ScanDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn iso_at(offset: usize) -> Vec<u8> {
    let mut data = vec![0; offset];
    data.extend_from_slice(b"CD001");
    data
}

#[test]
fn probe_rechecks_the_same_open_handle_after_a_size_change() {
    let dir = ScanDir::new();
    let path = dir.write("pending.bin", ZIP);
    let (mut file, meta) = open_import_file(&path).unwrap();
    let snapshot = FileSnapshot::new(&path, &meta);
    assert_eq!(
        read_archive_magic(&mut file, meta.len(), &path).unwrap(),
        Some("zip")
    );
    snapshot.verify_after_probe(&file).unwrap();
    fs::write(&path, b"PK\x03\x04more").unwrap();
    assert_eq!(
        snapshot.verify_after_probe(&file).unwrap_err(),
        "探测期间源文件发生变化，请重新导入"
    );
}

#[test]
fn magic_matches_only_complete_signatures_at_the_allowed_offsets() {
    let dir = ScanDir::new();
    let probe = |bytes: &[u8]| detect_archive_magic(&dir.write("样本", bytes)).unwrap();
    for (signature, format) in [
        (SEVEN_ZIP, "7z"),
        (ZIP, "zip"),
        (b"PK\x05\x06", "zip"),
        (b"PK\x07\x08", "zip"),
        (RAR4, "rar"),
        (RAR5, "rar"),
    ] {
        assert_eq!(probe(signature), Some(format));
        assert_eq!(probe(&signature[..signature.len() - 1]), None);
        assert_eq!(probe(&[b"x".as_slice(), signature].concat()), None);
    }
    for offset in [0x8001, 0x8801, 0x9001] {
        let mut data = iso_at(offset);
        assert_eq!(probe(&data), Some("iso"));
        assert_eq!(probe(&data[..data.len() - 1]), None);
        assert_eq!(probe(&iso_at(offset + 1)), None);
        data[..ZIP.len()].copy_from_slice(ZIP);
        assert_eq!(probe(&data), Some("zip"));
    }
    assert_eq!(probe(&[]), None);
    assert!(detect_archive_magic(&dir.0).is_err());
}

fn tar_header(magic: &[u8; 6]) -> [u8; 512] {
    let mut header = [0; 512];
    header[..8].copy_from_slice(b"game.txt");
    header[100..108].copy_from_slice(b"0000644\0");
    header[124..136].copy_from_slice(b"00000000000\0");
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(magic);
    let sum = header.iter().map(|&b| u32::from(b)).sum::<u32>();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    header
}

#[test]
fn tar_magic_requires_a_complete_block_and_valid_octal_checksum() {
    let dir = ScanDir::new();
    for magic in [b"ustar\0", b"ustar "] {
        let header = tar_header(magic);
        let path = dir.write("renamed.bin", &header);
        assert_eq!(detect_archive_magic(&path).unwrap(), Some("tar"));
        assert!(
            matches!(classify_import_source(&path).unwrap(), ClassifiedImportSource::Archive {
            format_hint: Some(hint), requires_seven_zip_format: true,
            payload_offset: 0, payload_length: None, ..
        } if hint == "tar")
        );
        assert_eq!(
            detect_archive_magic(&dir.write("short.bin", &header[..511])).unwrap(),
            None
        );
        for index in [0, 148, 155, 511] {
            let mut bad = header;
            bad[index] = b'9';
            assert!(classify_import_source(&dir.write("bad.bin", &bad)).is_err());
        }
    }
    let mut fake = [0; 512];
    fake[257..263].copy_from_slice(b"ustar\0");
    assert_eq!(
        detect_archive_signature(&dir.write("fake.bin", &fake)).unwrap(),
        None
    );
    assert_eq!(
        detect_archive_magic(&dir.write("bad.bin", &tar_header(b"other\0"))).unwrap(),
        None
    );
}

#[test]
fn tar_and_numeric_tar_volumes_use_the_same_titles_and_nested_formats() {
    let dir = ScanDir::new();
    let header = tar_header(b"ustar\0");
    dir.write("a.bin", &header);
    let single = dir.write("b.TAR", &header);
    let first = dir.write("c.tar.001", &header);
    let second = dir.write("c.tar.002", &[0; 512]);
    assert!(
        matches!(classify_import_source(&single).unwrap(), ClassifiedImportSource::Archive {
        format_hint: Some(hint), requires_seven_zip_format: true, suggested_title, ..
    } if hint == "tar" && suggested_title == "b")
    );
    assert!(
        matches!(classify_import_source(&second).unwrap(), ClassifiedImportSource::Archive {
        primary_archive, volume_files, format_hint: None, requires_seven_zip_format: true,
        payload_offset: 0, payload_length: None, suggested_title,
    } if primary_archive == first && volume_files == [first, second] && suggested_title == "c")
    );
    let nested = scan_staging_nested_candidates(&dir.0).unwrap();
    assert_eq!(nested.archives.len(), 3);
    for (candidate, (name, disguised, parts)) in nested.archives.iter().zip([
        ("a.bin", true, 1),
        ("b.TAR", false, 1),
        ("c.tar.001", false, 2),
    ]) {
        assert_eq!(candidate.relative_path, name);
        assert_eq!(candidate.detected_format.as_deref(), Some("tar"));
        assert_eq!(candidate.disguised_extension, disguised);
        assert_eq!(candidate.part_count, parts);
        assert_eq!(candidate.embedded_offset, None);
    }
}

fn mkv_prefix(size: usize) -> Vec<u8> {
    let mut bytes = b"\x1a\x45\xdf\xa3\x8b\x42\x82\x88matroska".to_vec();
    bytes.resize(size, 0);
    bytes
}

// 预先计算的校验值，避免使用被测函数生成样本。NextHeader 为 [Header, End]。
fn seven_zip_start(offset: u64, size: u64, crc: u32) -> Vec<u8> {
    let mut data = SEVEN_ZIP.to_vec();
    data.extend_from_slice(&[0, 4]);
    data.extend_from_slice(&crc.to_le_bytes());
    data.extend_from_slice(&offset.to_le_bytes());
    data.extend_from_slice(&size.to_le_bytes());
    data.extend_from_slice(&0x58c2_23be_u32.to_le_bytes());
    data.extend_from_slice(&[1, 0]);
    data
}

fn embedded_7z(prefix: usize) -> Vec<u8> {
    [mkv_prefix(prefix), seven_zip_start(0, 2, 0xb834_a808)].concat()
}

#[test]
fn mkv_7z_detection_agrees_at_top_level_and_in_staging_even_with_matching_extension() {
    let dir = ScanDir::new();
    let offset = 7 * 1024;
    let data = embedded_7z(offset);
    for name in ["movie.mkv", "movie.7z"] {
        let path = dir.write(name, &data);
        assert!(matches!(
            classify_import_source(&path).unwrap(),
            ClassifiedImportSource::Archive {
                format_hint: Some(hint), payload_offset, requires_seven_zip_format: true, ..
            } if hint == "7z" && payload_offset == offset as u64
        ));
    }
    let scanned = scan_staging_nested_candidates(&dir.0).unwrap();
    assert_eq!(scanned.archives.len(), 2);
    for candidate in scanned.archives {
        assert_eq!(candidate.detected_format.as_deref(), Some("7z"));
        assert!(candidate.disguised_extension);
        assert_eq!(candidate.embedded_offset, Some(offset as u64));
        let mut json = serde_json::to_value(&candidate).unwrap();
        assert_eq!(json["embeddedOffset"], offset);
        json.as_object_mut().unwrap().remove("embeddedOffset");
        assert_eq!(
            serde_json::from_value::<NestedImportCandidate>(json)
                .unwrap()
                .embedded_offset,
            None
        );
    }
}

#[test]
fn embedded_7z_checks_version_crc_truncation_and_next_header_arithmetic() {
    let dir = ScanDir::new();
    let mut version = seven_zip_start(0, 2, 0xb834_a808);
    version[6] = 1;
    for bad in [
        version,
        seven_zip_start(0, 2, 0xb834_a809),
        seven_zip_start(1, 2, 0xdd53_934e),
        seven_zip_start(0, 3, 0x2391_e467),
        seven_zip_start(u64::MAX, 2, 0x5b5a_78d0),
        seven_zip_start(0, u64::MAX, 0x4af8_2f91),
        seven_zip_start(0, 2, 0xb834_a808)[..31].to_vec(),
    ] {
        let data = [mkv_prefix(7168), bad].concat();
        let path = dir.write("sample.mkv", &data);
        assert_eq!(detect_archive_signature(&path).unwrap(), None);
        assert!(classify_import_source(&path).is_err());
    }
    assert!(
        scan_staging_nested_candidates(&dir.0)
            .unwrap()
            .archives
            .is_empty()
    );
}

#[test]
fn front_scan_survives_bad_header_and_chunk_boundary_but_stops_at_eight_mib() {
    let dir = ScanDir::new();
    for offset in [
        128 * 1024 - 3,
        256 * 1024 - 7,
        8 * 1024 * 1024 - 6,
        8 * 1024 * 1024 - 1,
    ] {
        let mut bytes = embedded_7z(offset);
        bytes[100..134].copy_from_slice(&seven_zip_start(0, 2, 0));
        let path = dir.write("sample.mp4", &bytes);
        assert_eq!(
            detect_archive_signature(&path).unwrap(),
            Some(DetectedArchive {
                format: "7z",
                payload_offset: offset as u64,
                payload_length: None,
            })
        );
    }
    let path = dir.write("sample.mp4", &embedded_7z(8 * 1024 * 1024));
    assert_eq!(detect_archive_signature(&path).unwrap(), None);
}

#[test]
fn front_scan_caps_both_candidate_count_and_crc_reads_but_still_checks_zip() {
    let dir = ScanDir::new();
    let probe = |data: &[u8]| detect_archive_signature(&dir.write("sample.jpg", data)).unwrap();
    let good = seven_zip_start(0, 2, 0xb834_a808);
    // 256 次中保留一次给尾部 EOCD，前部最后一次机会是第 255 个候选。
    for count in [254, 255, 256] {
        let mut bytes = vec![0xff];
        bytes.extend(seven_zip_start(0, 2, 0).repeat(count));
        let pos = bytes.len() as u64;
        bytes.extend(&good);
        assert_eq!(
            probe(&bytes),
            (count == 254).then_some(DetectedArchive {
                format: "7z",
                payload_offset: pos,
                payload_length: None,
            })
        );
        let zip_pos = bytes.len() as u64;
        bytes.extend(picture_zip(0, false, 0));
        if count >= 255 {
            assert_eq!(
                probe(&bytes),
                Some(DetectedArchive {
                    format: "zip",
                    payload_offset: zip_pos,
                    payload_length: None,
                })
            );
        }
    }

    // 每个头声明 1 MiB，结构正确但 CRC 错误。第二个头会耗尽读取预算。
    let mut large = RAR5.to_vec();
    large.extend([0, 0, 0, 0, 0x80, 0x80, 0x40, 1, 0, 0]);
    large.resize(RAR5.len() + 7 + 1024 * 1024, 0);
    for count in [1, 2] {
        let mut bytes = vec![0xff];
        bytes.extend(large.repeat(count));
        bytes.extend(&good);
        assert_eq!(probe(&bytes).is_some(), count == 1);
    }
}

#[test]
fn executables_skip_the_embedded_scan_and_iso_keeps_priority() {
    let dir = ScanDir::new();
    let data = embedded_7z(7168);
    for ext in ["EXE", "Dll", "msi", "sys", "Com", "SCR", "ocx", "cpl"] {
        let path = dir.write(&format!("setup.{ext}"), &data);
        assert_eq!(detect_archive_signature(&path).unwrap(), None);
        if matches!(ext, "EXE" | "msi") {
            assert!(matches!(
                classify_import_source(&path).unwrap(),
                ClassifiedImportSource::Installer { .. }
            ));
        } else {
            assert!(classify_import_source(&path).is_err());
        }
    }
    assert!(
        scan_staging_nested_candidates(&dir.0)
            .unwrap()
            .archives
            .is_empty()
    );
    let mut iso = iso_at(0x8801);
    iso[..data.len()].copy_from_slice(&data);
    assert_eq!(
        detect_archive_signature(&dir.write("image.bin", &iso)).unwrap(),
        Some(DetectedArchive {
            format: "iso",
            payload_offset: 0,
            payload_length: None,
        })
    );
}

#[test]
fn embedded_rar_validates_main_and_encrypted_headers_and_multibyte_size() {
    let dir = ScanDir::new();
    let prefix = b"\xff\xd8image\xff\xd9";
    let mut encrypted = vec![21, 4, 0, 0, 0, 10];
    encrypted.extend_from_slice(&[0; 16]);
    // 16384 字节首块越过 CRC 流式校验的缓冲区边界。
    let mut long = vec![0x80, 0x80, 1, 1];
    long.resize(16387, 0);
    for (magic, crc, header) in [
        (
            RAR4,
            vec![0xcf, 0x90],
            vec![0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0],
        ),
        (
            RAR5,
            0x3233_1ac5_u32.to_le_bytes().to_vec(),
            vec![3, 1, 0, 0],
        ),
        (RAR5, 0x6a82_d783_u32.to_le_bytes().to_vec(), encrypted),
        (RAR5, 0x3e75_de2f_u32.to_le_bytes().to_vec(), long),
    ] {
        let mut sample = [prefix.as_slice(), magic, &crc, &header].concat();
        let path = dir.write("image.jpg", &sample);
        assert_eq!(
            detect_archive_signature(&path).unwrap(),
            Some(DetectedArchive {
                format: "rar",
                payload_offset: prefix.len() as u64,
                payload_length: None,
            })
        );
        let scanned = scan_staging_nested_candidates(&dir.0).unwrap();
        assert_eq!(
            scanned.archives[0].embedded_offset,
            Some(prefix.len() as u64)
        );
        sample[prefix.len() + magic.len()] ^= 1;
        assert_eq!(
            detect_archive_signature(&dir.write("image.jpg", &sample)).unwrap(),
            None
        );
        sample[prefix.len() + magic.len()] ^= 1;
        sample.pop();
        assert_eq!(
            detect_archive_signature(&dir.write("image.jpg", &sample)).unwrap(),
            None
        );
    }
}

#[test]
fn rar4_legacy_comment_counts_towards_size_but_not_main_crc() {
    let dir = ScanDir::new();
    let prefix = b"\xff\xd8image\xff\xd9";
    // 主头 13 字节，后接 15 字节旧式注释子块。CRC 由独立工具预先计算。
    let mut header = [
        0x47, 0x71, 0x73, 2, 0, 28, 0, 0, 0, 0, 0, 0, 0, 9, 174, 0x75, 0, 0, 15, 0, 2, 0, 20, 0x30,
        71, 221, b'o', b'k',
    ];
    let probe = |head: &[u8]| {
        let bytes = [prefix.as_slice(), RAR4, head].concat();
        detect_archive_signature(&dir.write("image.jpg", &bytes)).unwrap()
    };
    let expected = Some(DetectedArchive {
        format: "rar",
        payload_offset: prefix.len() as u64,
        payload_length: None,
    });
    assert_eq!(probe(&header), expected);
    assert_eq!(probe(&header[..27]), None);
    header[0] ^= 1;
    assert_eq!(probe(&header), None);
    header[3] = 0;
    header[..2].copy_from_slice(&0xa17a_u16.to_le_bytes()); // 无注释标志，固定区 CRC 不够
    assert_eq!(probe(&header), None);
    header[..2].copy_from_slice(&0x0c3f_u16.to_le_bytes());
    assert_eq!(probe(&header), expected);
}

#[test]
fn rar5_requires_complete_fields_even_with_matching_crc() {
    let dir = ScanDir::new();
    let prefix = b"image";
    let probe = |crc: u32, header: &[u8]| {
        let bytes = [prefix.as_slice(), RAR5, &crc.to_le_bytes(), header].concat();
        detect_archive_signature(&dir.write("image.jpg", &bytes)).unwrap()
    };
    let expected = Some(DetectedArchive {
        format: "rar",
        payload_offset: prefix.len() as u64,
        payload_length: None,
    });
    assert_eq!(probe(0xe737_f926, &[8, 1, 3, 2, 0, 3, 1, 1, 0]), expected);
    let encryption = |version, check, n: u8| {
        let mut header = vec![5 + n, 4, 0, version, check, 10];
        header.resize(6 + n as usize, 0);
        header
    };
    assert_eq!(probe(0x6a82_d783, &encryption(0, 0, 16)), expected);
    assert_eq!(probe(0xa1e6_d974, &encryption(0, 1, 28)), expected);
    // 每行的 CRC 均覆盖实际 HeaderSize 编码和头内容。
    for (crc, bad) in [
        (0xe5de_3c3d, vec![2, 1, 0]),                // 缺 ArchiveFlags
        (0xdc3d_7be9, vec![3, 1, 0, 2]),             // 缺 VolumeNumber
        (0x93c7_6dce, vec![4, 1, 1, 1, 0]),          // ArchiveFlags 落在扩展区
        (0xa1f1_0f4c, vec![4, 1, 1, 3, 0]),          // 扩展区过长
        (0x397c_903a, vec![6, 1, 3, 2, 0x80, 0, 0]), // DataSize 跨入扩展区
        (0x0005_7847, vec![3, 1, 2, 0]),             // 只有 DataSize
        (0xbcc0_c68a, vec![4, 4, 0, 0, 0]),          // 缺 KDF
        (0xf45a_7fce, encryption(0, 0, 0)),
        (0xa247_82a9, encryption(0, 0, 15)),
        (0xbd60_57db, encryption(1, 0, 16)),
        (0x0ed2_ea74, encryption(0, 1, 27)),
        (0x8a06_e16c, vec![0x83, 0x80, 0x80, 0, 1, 0, 0]), // 4 字节 HeaderSize
    ] {
        assert_eq!(probe(crc, &bad), None, "{bad:?}");
    }
}

#[test]
fn embedded_rar_rejects_invalid_types_sizes_and_vint_overflow() {
    let dir = ScanDir::new();
    for header in [
        vec![0xbf, 0x5e, 0xe8, 0xd7, 2, 3, 0], // CRC 正确，但首块不能是服务头
        vec![0, 0, 0, 0, 1, 1, 0],
        vec![0, 0, 0, 0, 0x81, 0x80, 0x40, 1, 0],
        vec![0xff; 24],
        vec![0, 0, 0, 0, 2, 0x81, 0x80, 0],
    ] {
        let sample = [b"video".as_slice(), RAR5, &header].concat();
        assert_eq!(
            detect_archive_signature(&dir.write("x.mkv", &sample)).unwrap(),
            None
        );
    }
    for (kind, size) in [(0x74, 13), (0x73, 12), (0x73, 14)] {
        let header = [0xcf, 0x90, kind, 0, 0, size, 0, 0, 0, 0, 0, 0, 0];
        let sample = [b"video".as_slice(), RAR4, &header].concat();
        assert_eq!(
            detect_archive_signature(&dir.write("x.mkv", &sample)).unwrap(),
            None
        );
    }
}

fn picture_zip(prefix: usize, adjusted: bool, comment: u16) -> Vec<u8> {
    // 一个名为 x 的空文件。调整过的包以文件开头为基准，直接拼接的包以 ZIP 起点为基准。
    let local_offset = if adjusted { prefix as u32 } else { 0 };
    let mut local = [0; 31];
    local[..4].copy_from_slice(ZIP);
    local[4] = 20;
    local[26] = 1;
    local[30] = b'x';
    let mut cd = [0; 47];
    cd[..4].copy_from_slice(b"PK\x01\x02");
    cd[4] = 20;
    cd[6] = 20;
    cd[28] = 1;
    cd[42..46].copy_from_slice(&local_offset.to_le_bytes());
    cd[46] = b'x';
    let mut eocd = [0; 22];
    eocd[..4].copy_from_slice(b"PK\x05\x06");
    eocd[8] = 1;
    eocd[10] = 1;
    eocd[12] = cd.len() as u8;
    eocd[16..20].copy_from_slice(&(local_offset + local.len() as u32).to_le_bytes());
    eocd[20..22].copy_from_slice(&comment.to_le_bytes());
    let mut result = vec![0xff; prefix];
    result.extend(local);
    result.extend(cd);
    result.extend(eocd);
    result.resize(result.len() + usize::from(comment), b'!');
    result
}

#[test]
fn outer_format_wins_for_stored_archives_in_both_directions() {
    use std::io::{Cursor, Write};
    let dir = ScanDir::new();
    let prefix = b"\xff\xd8image\xff\xd9";
    let probe = |data: &[u8]| detect_archive_signature(&dir.write("image.jpg", data)).unwrap();
    let stored =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let rar = [RAR4, &[0xcf, 0x90, 0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0]].concat();
    for (name, inner) in [
        ("inner.7z", seven_zip_start(0, 2, 0xb834_a808)),
        ("inner.rar", rar),
    ] {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file(name, stored).unwrap();
        zip.write_all(&inner).unwrap();
        zip.start_file("readme.txt", stored).unwrap();
        zip.write_all(b"keep me").unwrap();
        let outer = zip.finish().unwrap().into_inner();
        let sample = [prefix.as_slice(), &outer].concat();
        assert_eq!(
            probe(&sample),
            Some(DetectedArchive {
                format: "zip",
                payload_offset: prefix.len() as u64,
                payload_length: None,
            })
        );
    }

    // 7z Copy 流中放入 x.zip，让 ZIP 尾注覆盖 7z NextHeader，两个候选都可通过校验。
    let next = [
        1, 4, 6, 0, 1, 9, 100, 0, 7, 11, 1, 0, 1, 1, 0, 12, 100, 0, 0, 5, 1, 17, 13, 0, b'x', 0,
        b'.', 0, b'z', 0, b'i', 0, b'p', 0, 0, 0, 0, 0,
    ];
    let mut start = seven_zip_start(100, next.len() as u64, 0xa5e3_0b8f);
    start.truncate(28);
    start.extend(0x54d4_da38_u32.to_le_bytes());
    let mut inner = picture_zip(0, false, next.len() as u16);
    inner[100..].copy_from_slice(&next);
    let mut sample = [prefix.as_slice(), &start, &inner].concat();
    assert_eq!(
        probe(&sample),
        Some(DetectedArchive {
            format: "7z",
            payload_offset: prefix.len() as u64,
            payload_length: None,
        })
    );
    sample[prefix.len()] = 0;
    assert_eq!(
        probe(&sample),
        Some(DetectedArchive {
            format: "zip",
            payload_offset: (prefix.len() + 32) as u64,
            payload_length: None,
        })
    );
}

#[test]
fn adjusted_zip_and_zip64_with_reversed_central_directory_beat_stored_inner_7z() {
    let dir = ScanDir::new();
    let probe = |name: &str, data: &[u8]| detect_archive_signature(&dir.write(name, data)).unwrap();
    let prefix_len = 2 * 1024 * 1024;
    let inner_7z = seven_zip_start(0, 2, 0xb834_a808);

    // 构造两个本地条目：第 1 个存储 inner.7z（位置靠前），第 2 个存储 readme.txt（位置靠后）；
    // 但中央目录逆序排放（先列 readme.txt，后列 inner.7z）且使用绝对偏移。
    let build_local = |name: &[u8], body: &[u8]| {
        let mut out = vec![0; 30];
        out[..4].copy_from_slice(b"PK\x03\x04");
        out[4] = 20;
        out[18..22].copy_from_slice(&(body.len() as u32).to_le_bytes());
        out[22..26].copy_from_slice(&(body.len() as u32).to_le_bytes());
        out[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(body);
        out
    };
    let build_cd = |name: &[u8], body_len: u32, local_off: u64, use_zip64: bool| {
        let mut out = vec![0; 46];
        out[..4].copy_from_slice(b"PK\x01\x02");
        out[4] = if use_zip64 { 45 } else { 20 };
        out[6] = if use_zip64 { 45 } else { 20 };
        out[28..30].copy_from_slice(&(name.len() as u16).to_le_bytes());
        if use_zip64 {
            out[20..28].fill(0xff);
            out[30..32].copy_from_slice(&28u16.to_le_bytes());
            out[42..46].fill(0xff);
            out.extend_from_slice(name);
            out.extend_from_slice(&[1, 0, 24, 0]);
            out.extend_from_slice(&(u64::from(body_len)).to_le_bytes());
            out.extend_from_slice(&(u64::from(body_len)).to_le_bytes());
            out.extend_from_slice(&local_off.to_le_bytes());
        } else {
            out[20..24].copy_from_slice(&body_len.to_le_bytes());
            out[24..28].copy_from_slice(&body_len.to_le_bytes());
            out[42..46].copy_from_slice(&(local_off as u32).to_le_bytes());
            out.extend_from_slice(name);
        }
        out
    };

    for use_zip64 in [false, true] {
        let mut bytes = vec![0xaa; prefix_len];
        let local_inner = bytes.len() as u64;
        bytes.extend_from_slice(&build_local(b"inner.7z", &inner_7z));
        let local_readme = bytes.len() as u64;
        bytes.extend_from_slice(&build_local(b"readme.txt", b"keep sibling"));
        let cd_pos = bytes.len() as u64;
        // 刻意逆序写入中央目录：第一项指向靠后的 readme.txt，第二项才指向靠前的 inner.7z
        bytes.extend_from_slice(&build_cd(b"readme.txt", 12, local_readme, use_zip64));
        bytes.extend_from_slice(&build_cd(
            b"inner.7z",
            inner_7z.len() as u32,
            local_inner,
            use_zip64,
        ));
        let cd_size = bytes.len() as u64 - cd_pos;
        if use_zip64 {
            let z64_pos = bytes.len() as u64;
            let mut z64 = [0u8; 56];
            z64[..4].copy_from_slice(b"PK\x06\x06");
            z64[4..12].copy_from_slice(&44u64.to_le_bytes());
            z64[12] = 45;
            z64[14] = 45;
            z64[24..32].copy_from_slice(&2u64.to_le_bytes());
            z64[32..40].copy_from_slice(&2u64.to_le_bytes());
            z64[40..48].copy_from_slice(&cd_size.to_le_bytes());
            z64[48..56].copy_from_slice(&cd_pos.to_le_bytes());
            bytes.extend_from_slice(&z64);
            let mut loc = [0u8; 20];
            loc[..4].copy_from_slice(b"PK\x06\x07");
            loc[8..16].copy_from_slice(&z64_pos.to_le_bytes());
            loc[16..20].copy_from_slice(&1u32.to_le_bytes());
            bytes.extend_from_slice(&loc);
            let mut eocd = [0u8; 22];
            eocd[..4].copy_from_slice(b"PK\x05\x06");
            eocd[8..12].fill(0xff);
            eocd[12..20].fill(0xff);
            bytes.extend_from_slice(&eocd);
        } else {
            let mut eocd = [0u8; 22];
            eocd[..4].copy_from_slice(b"PK\x05\x06");
            eocd[8..10].copy_from_slice(&2u16.to_le_bytes());
            eocd[10..12].copy_from_slice(&2u16.to_le_bytes());
            eocd[12..16].copy_from_slice(&(cd_size as u32).to_le_bytes());
            eocd[16..20].copy_from_slice(&(cd_pos as u32).to_le_bytes());
            bytes.extend_from_slice(&eocd);
        }
        let name = if use_zip64 {
            "reversed64.jpg"
        } else {
            "reversed.jpg"
        };
        assert_eq!(
            probe(name, &bytes),
            Some(DetectedArchive {
                format: "zip",
                payload_offset: prefix_len as u64,
                payload_length: None,
            }),
            "绝对偏移且目录逆序的 {} 必须优先识别外层 ZIP",
            name
        );
    }
}

#[test]
fn picture_zip_accepts_relative_and_adjusted_offsets_with_eof_aligned_comments() {
    let dir = ScanDir::new();
    let prefix = 4321;
    for (adjusted, comment) in [(false, 0), (true, 0), (false, u16::MAX), (true, 64)] {
        let mut bytes = picture_zip(prefix, adjusted, comment);
        if comment > 0 {
            // 假 EOCD 在注释内，不能掩盖真正的记录。
            let end = bytes.len();
            bytes[end - 22..end - 18].copy_from_slice(b"PK\x05\x06");
        }
        if adjusted && comment == 0 {
            let end = bytes.len();
            bytes.splice(end - 22..end - 22, [0; 9]);
        }
        let path = dir.write("picture.zip", &bytes);
        assert!(matches!(
            classify_import_source(&path).unwrap(),
            ClassifiedImportSource::Archive {
                format_hint: Some(hint), payload_offset, requires_seven_zip_format: true, ..
            } if hint == "zip" && payload_offset == prefix as u64
        ));
        let nested = scan_staging_nested_candidates(&dir.0).unwrap();
        assert_eq!(nested.archives[0].embedded_offset, Some(prefix as u64));
        assert!(nested.archives[0].disguised_extension);
    }
    let ordinary = dir.write("original.zip", &picture_zip(0, false, 0));
    assert_eq!(
        detect_archive_signature(&ordinary).unwrap(),
        Some(DetectedArchive {
            format: "zip",
            payload_offset: 0,
            payload_length: None,
        })
    );
}

#[test]
fn large_prefix_zip_is_found_beyond_the_front_window() {
    let dir = ScanDir::new();
    let prefix = 9 * 1024 * 1024;
    let path = dir.write("image.jpg", &picture_zip(prefix, true, 0));
    assert!(
        matches!(classify_import_source(&path).unwrap(), ClassifiedImportSource::Archive {
        format_hint: Some(hint), payload_offset, requires_seven_zip_format: true, ..
    } if hint == "zip" && payload_offset == prefix as u64)
    );
}

#[test]
fn picture_zip_rejects_split_eocd_and_truncated_local_fields() {
    let dir = ScanDir::new();
    let prefix = 100;
    let probe = |data: &[u8]| detect_archive_signature(&dir.write("sample.jpg", data)).unwrap();
    for adjusted in [false, true] {
        let bytes = picture_zip(prefix, adjusted, 0);
        let eocd = bytes.len() - 22;
        for index in [
            eocd + 4,
            eocd + 6,
            eocd + 8,
            eocd + 10,
            prefix + 26,
            prefix + 28,
        ] {
            let mut broken = bytes.clone();
            broken[index] += 1;
            assert_eq!(probe(&broken), None, "位置 {index}");
        }
        // 保留本地签名并修正目录位置，只截断本地头。
        for kept in [4, 29, 30] {
            let mut broken = bytes.clone();
            broken[eocd + 16] -= 31 - kept;
            broken.drain(prefix + kept as usize..prefix + 31);
            assert_eq!(probe(&broken), None);
        }
    }
}

fn picture_zip64(prefix: usize, adjusted: bool) -> Vec<u8> {
    let mut bytes = picture_zip(prefix, adjusted, 0);
    bytes.truncate(bytes.len() - 22);
    let base = if adjusted { 0 } else { prefix };
    let cd = prefix + 31;
    bytes[prefix + 4] = 45;
    bytes[cd + 6] = 45;
    bytes[cd + 20..cd + 28].fill(0xff);
    bytes[cd + 30] = 32;
    bytes[cd + 42..cd + 46].fill(0xff);
    // 先跳过无关扩展，再跳过两个 ZIP64 长度字段才能取得本地偏移。
    bytes.extend([0xfe, 0xca, 0, 0, 1, 0, 24, 0]);
    bytes.extend([0; 16]);
    bytes.extend(((prefix - base) as u64).to_le_bytes());
    let pos = bytes.len();
    let mut record = [0; 56];
    record[..4].copy_from_slice(b"PK\x06\x06");
    record[4] = 44;
    record[12] = 45;
    record[14] = 45;
    record[24] = 1;
    record[32] = 1;
    record[40..48].copy_from_slice(&((pos - cd) as u64).to_le_bytes());
    record[48..56].copy_from_slice(&((cd - base) as u64).to_le_bytes());
    bytes.extend(record);
    let mut locator = [0; 20];
    locator[..4].copy_from_slice(b"PK\x06\x07");
    locator[8..16].copy_from_slice(&((pos - base) as u64).to_le_bytes());
    locator[16] = 1;
    bytes.extend(locator);
    let mut eocd = [0; 22];
    eocd[..4].copy_from_slice(b"PK\x05\x06");
    eocd[8..20].fill(0xff);
    bytes.extend(eocd);
    bytes
}

fn mp4_trailer() -> Vec<u8> {
    let mut trailer = vec![0; 17_426];
    trailer[16..20].copy_from_slice(ZIP);
    trailer[100..104].copy_from_slice(b"PK\x05\x06");
    // 伪 EOCD 的注释恰好抵达 EOF，但没有中央目录，不能将其当作归档边界。
    let end = trailer.len();
    trailer[end - 30..end - 26].copy_from_slice(b"PK\x05\x06");
    trailer[end - 10] = 8;
    trailer[end - 8..].copy_from_slice(b"\0\0\0\x08mdat");
    trailer
}

#[test]
fn zip_and_zip64_keep_the_comment_but_exclude_mp4_trailing_noise() {
    let dir = ScanDir::new();
    let mp4 = b"\0\0\0\x10ftypisom\0\0\0\0\0\0\0\x08moov\0\0\0\x08free\0\0\0\0mdat";
    for prefix in [0, 4096] {
        for adjusted in [false, true] {
            for mut bytes in [
                picture_zip(prefix, adjusted, 0),
                picture_zip64(prefix, adjusted),
            ] {
                if prefix != 0 {
                    bytes[..mp4.len()].copy_from_slice(mp4);
                }
                let len = bytes.len();
                bytes[len - 2..].copy_from_slice(&211u16.to_le_bytes());
                bytes.extend([b'!'; 211]);
                let length = (bytes.len() - prefix) as u64;
                bytes.extend(mp4_trailer());
                let name = if prefix == 0 { "game.zip" } else { "game.mp4" };
                let path = dir.write(name, &bytes);
                assert_eq!(
                    detect_archive_signature(&path).unwrap(),
                    Some(DetectedArchive {
                        format: "zip",
                        payload_offset: prefix as u64,
                        payload_length: Some(length),
                    })
                );
                assert!(
                    matches!(classify_import_source(&path).unwrap(), ClassifiedImportSource::Archive {
                    format_hint: Some(hint), requires_seven_zip_format: true, payload_offset,
                    payload_length: Some(n), ..
                } if hint == "zip" && payload_offset == prefix as u64 && n == length)
                );
                // 同一输入只允许在隔离导入中截尾，外部存档和快照的预检必须原样拒绝。
                assert!(
                    galvault_core::validate_zip_central_directory_limits(
                        &mut std::io::Cursor::new(&bytes),
                        10
                    )
                    .is_err()
                );
                assert!(crate::sentinel::open_save_zip(fs::File::open(&path).unwrap()).is_err());
                assert!(crate::sentinel::inspect_snapshot_zip_is_clean(&path).is_err());
            }
        }
    }
    let nested = scan_staging_nested_candidates(&dir.0).unwrap();
    assert_eq!(nested.archives.len(), 2);
    assert_eq!(nested.archives[0].embedded_offset, Some(4096));
    assert_eq!(nested.archives[1].embedded_offset, None);
    assert!(
        nested
            .archives
            .iter()
            .all(|c| c.detected_format.as_deref() == Some("zip"))
    );
}

#[test]
fn zip_trimming_requires_every_central_entry_and_an_exact_directory_end() {
    let dir = ScanDir::new();
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for name in ["a", "b"] {
        zip.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
    }
    let body = zip.finish().unwrap().into_inner();
    let second = body.windows(4).rposition(|w| w == b"PK\x01\x02").unwrap();
    let budget = 30 + 2 * 46; // 一个 LFH 和两个 CDFH 的固定部分
    for prefix in [0, 256] {
        let mut bytes = vec![0xff; prefix];
        bytes.extend(&body);
        bytes.extend(mp4_trailer());
        let probe = |bytes: &[u8], remaining| {
            let mut file = fs::File::open(dir.write("sample.mp4", bytes)).unwrap();
            let len = bytes.len() as u64;
            let result = signature::embedded_zip(&mut file, len, 256, remaining).unwrap();
            if prefix == 0 && remaining == budget {
                assert_eq!(
                    signature::zip_length_at_start(&mut file, len).unwrap(),
                    result.and_then(|zip| zip.payload_length)
                );
            }
            result
        };
        assert_eq!(
            probe(&bytes, budget),
            Some(DetectedArchive {
                format: "zip",
                payload_offset: prefix as u64,
                payload_length: Some(body.len() as u64),
            })
        );
        assert_eq!(probe(&bytes, budget - 1), None);
        // 第二项签名、盘号、变长区越界、本地头越界、声明短一字节留下目录残片。
        for (field, value) in [(0, 0), (34, 1), (32, 255), (42, 255), (28, 0)] {
            let mut broken = bytes.clone();
            broken[prefix + second + field] = value;
            assert_eq!(
                probe(&broken, budget),
                None,
                "prefix={prefix}, field={field}"
            );
        }
    }
}

#[test]
fn zip_tail_scan_is_bounded_and_requires_real_directory_and_local_headers() {
    let dir = ScanDir::new();
    let probe = |bytes: &[u8]| detect_archive_signature(&dir.write("movie.mp4", bytes)).unwrap();
    assert_eq!(probe(&mp4_trailer()), None);
    let prefix = 64;
    let mut bytes = picture_zip64(prefix, false);
    let eocd = bytes.len() - 22;
    bytes.extend(mp4_trailer());
    for at in [prefix, prefix + 31, eocd - 76, eocd - 20, eocd] {
        let mut broken = bytes.clone();
        broken[at] = 0;
        assert_eq!(probe(&broken), None, "位置 {at}");
    }
    bytes[eocd + 20..eocd + 22].fill(0xff);
    assert_eq!(probe(&bytes), None);

    let mut bytes = picture_zip(prefix, false, u16::MAX);
    let length = bytes.len() - prefix;
    bytes.resize(bytes.len() + 2 * 1024 * 1024 - 22 - u16::MAX as usize, 0);
    assert_eq!(probe(&bytes).unwrap().payload_length, Some(length as u64));
    bytes.push(0);
    assert_eq!(probe(&bytes), None);

    let mut bytes = picture_zip(prefix, false, 0);
    let mut fake = [0; 22];
    fake[..4].copy_from_slice(b"PK\x05\x06");
    bytes.extend(fake.repeat(255));
    assert_eq!(probe(&bytes).unwrap().payload_length, Some(100));
    bytes.extend(fake);
    assert_eq!(probe(&bytes), None);
}

#[test]
fn optional_zip64_locator_is_distinguished_from_a_signature_in_a_zip_entry_comment() {
    let dir = ScanDir::new();
    let prefix = 64;
    for adjusted in [false, true] {
        // ZIP64 的目录仍在 32 位范围内，普通 EOCD 也可能直接填写真实值。
        let mut zip64 = picture_zip64(prefix, adjusted);
        let eocd = zip64.len() - 22;
        let record = eocd - 20 - 56;
        zip64[eocd + 8..eocd + 12].copy_from_slice(&[1, 0, 1, 0]);
        zip64.copy_within(record + 40..record + 44, eocd + 12);
        zip64.copy_within(record + 48..record + 52, eocd + 16);

        // 普通 ZIP 的最后一个目录项恰有 20 字节注释，开头与定位符同名。
        let mut classic = picture_zip(prefix, adjusted, 0);
        let eocd = classic.len() - 22;
        classic[eocd - 47 + 32] = 20;
        classic[eocd + 12] += 20;
        classic.splice(eocd..eocd, *b"PK\x06\x07not-a-locator!!!");
        for mut bytes in [classic, zip64] {
            let length = (bytes.len() - prefix) as u64;
            bytes.extend(mp4_trailer());
            let path = dir.write("movie.mp4", &bytes);
            assert_eq!(
                detect_archive_signature(&path).unwrap(),
                Some(DetectedArchive {
                    format: "zip",
                    payload_offset: prefix as u64,
                    payload_length: Some(length),
                })
            );
        }
    }
}

#[test]
fn picture_zip64_accepts_both_offset_bases_extensions_and_mixed_sentinels() {
    let dir = ScanDir::new();
    let prefix = 5000;
    let check = |bytes: &[u8]| {
        assert_eq!(
            detect_archive_signature(&dir.write("image.jpg", bytes)).unwrap(),
            Some(DetectedArchive {
                format: "zip",
                payload_offset: prefix as u64,
                payload_length: None,
            })
        )
    };
    for adjusted in [false, true] {
        let mut bytes = picture_zip64(prefix, adjusted);
        check(&bytes);
        let eocd = bytes.len() - 22;
        let locator = eocd - 20;
        let record = locator - 56;
        bytes[eocd + 4..eocd + 12].copy_from_slice(&[0xff, 0xff, 0, 0, 1, 0, 1, 0]);
        check(&bytes);
        if adjusted {
            bytes.splice(locator..locator, [0; 4100]); // 绝对定位允许间隙
        } else {
            bytes[record + 4] += 8;
            bytes.splice(locator..locator, [0; 8]); // 相对定位含可扩展数据区
        }
        check(&bytes);
    }
}

#[test]
fn picture_zip64_rejects_inconsistent_disks_records_lengths_and_offsets() {
    let dir = ScanDir::new();
    let prefix = 50;
    for adjusted in [false, true] {
        let bytes = picture_zip64(prefix, adjusted);
        let eocd = bytes.len() - 22;
        let locator = eocd - 20;
        let record = locator - 56;
        let extra = prefix + 31 + 47;
        for (pos, value) in [
            (locator, 0),
            (locator + 4, 1),
            (locator + 15, 0xff),
            (locator + 16, 2),
            (record, 0),
            (record + 4, 43),
            (record + 11, 0xff),
            (record + 16, 1),
            (record + 20, 1),
            (record + 24, 2),
            (record + 32, 0),
            (record + 40, 45),
            (record + 47, 0xff),
            (record + 55, 0xff),
            (extra + 2, 255),
            (extra + 4, 2),
            (extra + 6, 23),
            (extra + 6, 25),
            (extra + 31, 0xff),
        ] {
            let mut bad = bytes.clone();
            bad[pos] = value;
            assert_eq!(
                detect_archive_signature(&dir.write("bad.jpg", &bad)).unwrap(),
                None,
                "{pos}"
            );
        }
    }
}

#[test]
fn picture_zip_rejects_false_tail_and_invalid_central_or_local_headers() {
    let dir = ScanDir::new();
    let prefix = 100;
    for adjusted in [false, true] {
        let bytes = picture_zip(prefix, adjusted, 0);
        let eocd = bytes.len() - 22;
        let cd = eocd - 47;
        for (index, value) in [
            (prefix, 0),
            (cd, 0),
            (cd + 42, 255),
            (cd + 28, 100),
            (eocd, 0),
            (eocd + 10, 0),
            (eocd + 12, 45),
            (eocd + 15, 255),
            (eocd + 19, 255),
            (eocd + 20, 1),
        ] {
            let mut broken = bytes.clone();
            broken[index] = value;
            assert_eq!(
                detect_archive_signature(&dir.write("test.jpg", &broken)).unwrap(),
                None,
                "位置 {index}"
            );
        }
    }
    let raw = dir.write("image.jpg", b"image data, no ZIP here PK\x05\x06");
    assert_eq!(detect_archive_signature(&raw).unwrap(), None);
}

#[test]
fn single_archives_only_override_absent_or_conflicting_extensions() {
    let iso = iso_at(0x9001);
    for (name, bytes, hint, needs_seven_zip) in [
        ("游戏.mp4", SEVEN_ZIP, Some("7z"), true),
        ("游戏.pdf", ZIP, Some("zip"), true),
        ("游戏.bak", RAR4, Some("rar"), true),
        ("游戏.删", RAR5, Some("rar"), true),
        ("游戏", ZIP, Some("zip"), true),
        ("游戏.iso.bak", &iso, Some("iso"), true),
        ("游戏.zip", SEVEN_ZIP, Some("7z"), true),
        ("游戏.7z", ZIP, Some("zip"), true),
        ("游戏.rar", &iso, Some("iso"), true),
        ("游戏.iso", RAR5, Some("rar"), true),
        ("游戏.ZIP", ZIP, None, false),
        ("游戏.7Z", SEVEN_ZIP, None, true),
        ("游戏.RAR", RAR4, None, true),
        ("游戏.ISO", &iso, None, true),
        ("游戏.zip", &[], None, false),
        ("游戏.7z", &[], None, true),
        ("游戏.rar", &[], None, true),
        ("游戏.iso", &[], None, true),
        ("游戏.tar", &[], Some("tar"), true),
    ] {
        // 大小写不同的样本分目录创建，避免复用 NTFS 已保留的文件名。
        let sample = ScanDir::new();
        let path = sample.write(name, bytes);
        assert_eq!(
            classify_import_source(&path).unwrap(),
            ClassifiedImportSource::Archive {
                primary_archive: path.clone(),
                volume_files: vec![path],
                requires_seven_zip_format: needs_seven_zip,
                format_hint: hint.map(str::to_owned),
                payload_offset: 0,
                payload_length: None,
                suggested_title: "游戏".into(),
            },
            "单卷类型或格式提示错误：{name}"
        );
    }
    let dir = ScanDir::new();
    assert!(classify_import_source(&dir.write("影片.mp4", b"ftyp")).is_err());
    for name in ["Game.2026", "Game.02"] {
        let path = dir.0.join(name);
        fs::create_dir(&path).unwrap();
        assert!(matches!(
            classify_import_source(&path).unwrap(),
            ClassifiedImportSource::ExtractedFolder { .. }
        ));
    }
    for name in ["Game.exe", "setup.msi"] {
        assert!(matches!(
            classify_import_source(&dir.write(name, ZIP)).unwrap(),
            ClassifiedImportSource::Installer { .. }
        ));
    }
}

#[test]
fn nested_archive_groups_use_one_primary_and_skip_incomplete_resources() {
    let dir = ScanDir::new();
    for (name, bytes) in [
        ("b.7z.002", b"22".as_slice()),
        ("B.7z.001", SEVEN_ZIP),
        ("a.z01", b"1"),
        ("a.zip", RAR5),
        ("c.part02.rar", b"22"),
        ("c.part01.rar", b"1"),
        ("d.r00", b"22"),
        ("d.rar", b"1"),
        ("chapter.01", b"plain-game-asset"),
        ("voice.02", b"2"),
        ("sound.001", b"1"),
        ("sound.003", b"3"),
        ("missing.z01", ZIP),
        ("重复.part1.rar", b"1"),
        ("重复.part01.rar", b"1"),
        ("e.7z", b""),
        ("F.iso", b""),
        ("g.zip", SEVEN_ZIP),
        ("h.删", ZIP),
        (r"子目录\a.zip", ZIP),
        (r"子目录\voice.01", RAR4),
        (STAGE_META_FILE_NAME, ZIP),
    ] {
        dir.write(name, bytes);
    }
    dir.write(r"子目录\A.mp4", &iso_at(0x8001));
    let scanned = scan_staging_nested_candidates(&dir.0).unwrap();
    assert!(scanned.installers.is_empty());
    let actual: Vec<_> = scanned
        .archives
        .iter()
        .map(|c| {
            assert_eq!(c.kind, NestedRelayActionKind::ExtractArchive);
            (
                c.relative_path.as_str(),
                c.detected_format.as_deref().unwrap(),
                c.disguised_extension,
                c.part_count,
                c.size_bytes,
            )
        })
        .collect();
    assert_eq!(
        actual,
        [
            ("a.zip", "zip", false, 2, 9),
            ("B.7z.001", "7z", false, 2, 8),
            ("c.part01.rar", "rar", false, 2, 3),
            ("d.rar", "rar", false, 2, 3),
            ("e.7z", "7z", false, 1, 0),
            ("F.iso", "iso", false, 1, 0),
            ("g.zip", "7z", true, 1, 6),
            ("h.删", "zip", true, 1, 4),
            (r"子目录\A.mp4", "iso", true, 1, 0x8006),
            (r"子目录\a.zip", "zip", false, 1, 4),
            (r"子目录\voice.01", "rar", false, 1, 7),
        ]
    );
    assert_eq!(
        serde_json::to_value(&scanned.archives[6]).unwrap(),
        serde_json::json!({
            "relativePath": "g.zip", "kind": "extractArchive", "detectedFormat": "7z",
            "disguisedExtension": true, "partCount": 1, "sizeBytes": 6
        })
    );
}

#[test]
fn nested_installers_match_names_and_local_companions_but_exclude_helpers() {
    let dir = ScanDir::new();
    for name in [
        "Game.exe",
        "Game-data.bin",
        "Install.exe",
        "setupJP.EXE",
        "gameInstaller.exe",
        "Autorun.exe",
        "Installer64.exe",
        "Custom.exe",
        "Custom-1.BIN",
        "setup-3.bin",
        "vcredist.msi",
        r"包内\Setup.exe",
        r"包内\setup-1.bin",
        r"包内\SETUP-2a.bin",
        r"包内\setup-.bin",
        r"包内\setup-2!.bin",
        r"包内\setup-backup.bin",
        r"包内\Game-1.bin",
        r"包内\应用.MSI",
    ] {
        dir.write(name, b"12");
    }
    // 即便存在同名伴随卷，卸载器、运行库和崩溃处理工具也不能进入候选。
    for name in [
        "unins000",
        "Uninstall",
        "vcredist_setup",
        "VC_redist.x64",
        "DXSETUP",
        "UEPrereqSetup",
        "UE4PrereqSetup_x64",
        "oalinst64",
        "UnityCrashHandler64",
        "crashreport",
        "CrashHandler",
        "notification_helper",
        "createdump",
    ] {
        dir.write(&format!("{name}.exe"), b"MZ");
        dir.write(&format!("{name}-1.bin"), b"1");
    }
    let scanned = scan_staging_nested_candidates(&dir.0).unwrap();
    assert!(scanned.archives.is_empty());
    let actual: Vec<_> = scanned
        .installers
        .iter()
        .map(|item| {
            assert_eq!(item.kind, NestedRelayActionKind::RunInstaller);
            assert!(!item.disguised_extension);
            (
                item.relative_path.as_str(),
                item.detected_format.as_deref().unwrap(),
                item.part_count,
                item.size_bytes,
            )
        })
        .collect();
    assert_eq!(
        actual,
        [
            ("Autorun.exe", "exe", 1, 2),
            ("Custom.exe", "exe", 2, 4),
            ("gameInstaller.exe", "exe", 1, 2),
            ("Install.exe", "exe", 1, 2),
            ("Installer64.exe", "exe", 1, 2),
            ("setupJP.EXE", "exe", 1, 2),
            ("vcredist.msi", "msi", 1, 2),
            (r"包内\Setup.exe", "exe", 3, 6),
            (r"包内\应用.MSI", "msi", 1, 2),
        ]
    );
    assert_eq!(
        serde_json::to_value(&scanned.installers[0]).unwrap()["kind"],
        "runInstaller"
    );
}

#[test]
fn manual_scan_excludes_executables_and_installers_at_the_fourth_level() {
    let dir = ScanDir::new();
    dir.write(r"A\B\C\D\Game.EXE", b"MZ");
    dir.write(r"A\B\C\D\Install.MsI", b"msi");
    dir.write(r"A\B\C\D\E\Deep.exe", b"MZ");
    dir.write(r"Extra\readme.txt", b"doc");
    let files = scan_staging_files(&dir.0).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].relative_path, r"Extra\readme.txt");
    assert_eq!(
        scan_and_merge_staging_exe_candidates(&dir.0, "Game", &[]).unwrap(),
        [r"A\B\C\D\Game.EXE"]
    );
}

#[test]
fn nested_directory_depth_stops_after_four_levels() {
    let dir = ScanDir::new();
    dir.write(r"一\二\三\四\保留.zip", ZIP);
    dir.write(r"一\二\三\四\五\忽略.7z", SEVEN_ZIP);
    dir.write(r"一\二\三\四\五\setup.exe", b"MZ");
    let scanned = scan_staging_nested_candidates(&dir.0).unwrap();
    assert_eq!(scanned.archives.len(), 1);
    assert_eq!(scanned.archives[0].relative_path, r"一\二\三\四\保留.zip");
    assert!(scanned.installers.is_empty());
}

#[test]
fn nested_entry_budget_includes_directories_and_preserves_earlier_results() {
    let dir = ScanDir::new();
    dir.write("保留.7z", SEVEN_ZIP);
    dir.write(STAGE_META_FILE_NAME, ZIP);
    for name in ["a", "b"] {
        let child = dir.0.join(name);
        fs::create_dir(&child).unwrap();
        for i in 0..2048 {
            fs::write(child.join(format!("{i}.msi")), []).unwrap();
        }
    }
    let scanned = scan_staging_nested_candidates(&dir.0).unwrap();
    assert_eq!(scanned.archives.len(), 1);
    assert_eq!(scanned.archives[0].relative_path, "保留.7z");
    assert_eq!(scanned.installers.len(), 4096 - 4);
}

#[test]
fn magic_and_nested_scans_reject_junctions_including_root_and_ancestors() {
    let dir = ScanDir::new();
    dir.write(r"目标\子目录\样本.mp4", SEVEN_ZIP);
    let stage = dir.0.join("stage");
    fs::create_dir(&stage).unwrap();
    let link = stage.join("link");
    let output = std::process::Command::new("cmd.exe")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(&link)
        .arg(dir.0.join("目标"))
        .output()
        .unwrap();
    assert!(output.status.success(), "创建测试目录联接失败：{output:?}");
    for root in [&stage, &link, &link.join("子目录")] {
        let error = scan_staging_nested_candidates(root).unwrap_err();
        assert!(error.contains("重解析点"), "{error}");
        assert!(scan_staging_files(root).unwrap_err().contains("重解析点"));
    }
    let error = detect_archive_magic(&link.join(r"子目录\样本.mp4")).unwrap_err();
    assert!(error.contains("重解析点"), "{error}");
    assert!(
        detect_archive_signature(&link.join(r"子目录\样本.mp4"))
            .unwrap_err()
            .contains("重解析点")
    );
    fs::remove_dir(&link).unwrap();
}
