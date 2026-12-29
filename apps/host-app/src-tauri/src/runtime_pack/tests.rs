use super::archive_dotnet::{DotNetPeerArch, verify_existing_dotnet_peer_arch_integrity};
use super::*;

#[test]
fn all_automatic_assets_must_pin_hash_or_require_a_known_publisher() {
    let valid = load_embedded_manifest().unwrap();
    assert_eq!(
        valid
            .modules
            .iter()
            .map(|entry| usize::from(entry.download_url.is_some()) + entry.additional_assets.len())
            .sum::<usize>(),
        15
    );
    for additional in [false, true] {
        for require in [false, true] {
            let mut manifest = valid.clone();
            let entry = manifest
                .modules
                .iter_mut()
                .find(|e| e.module_id == RuntimeModuleId::LavFilters)
                .unwrap();
            if additional {
                entry.additional_assets[0].expected_sha256 = None;
                entry.additional_assets[0].require_authenticode = require;
            } else {
                entry.expected_sha256 = None;
                entry.require_authenticode = require;
            }
            let error =
                RuntimePackManifest::from_json_str(&serde_json::to_string(&manifest).unwrap())
                    .unwrap_err();
            assert!(
                error.contains(if additional {
                    "additionalAssets[0]"
                } else {
                    "主资产"
                }),
                "{error}"
            );
            assert!(error.contains("发布者"), "{error}");
        }
    }
}

#[test]
#[cfg(windows)]
fn locked_download_reports_residue_and_cleanup_result() {
    use std::os::windows::fs::OpenOptionsExt;
    let path = std::env::temp_dir().join(format!("galvault-locked-{}", Uuid::new_v4()));
    let _cleanup = TempPathGuard::file(path.clone());
    fs::write(&path, b"bad").unwrap();
    let locked = File::options()
        .read(true)
        .share_mode(1)
        .open(&path)
        .unwrap();
    let check =
        || verify_downloaded_temp_file(&path, Some(&"0".repeat(64)), false, None).unwrap_err();
    let err = check();
    assert!(
        err.contains("SHA-256 校验失败") && err.contains("清理失败"),
        "{err}"
    );
    assert!(
        err.contains(&*path.to_string_lossy()) && !err.contains("已立即销毁"),
        "{err}"
    );
    assert!(path.is_file());
    drop(locked);
    assert!(check().contains("已删除"));
    assert!(check().contains("已不存在"));
}

#[test]
fn output_probe_only_falls_back_on_a_confirmed_empty_directory() {
    use verify_download::has_any_entries;
    let root = std::env::temp_dir().join(format!("galvault-output-{}", Uuid::new_v4()));
    let _cleanup = TempPathGuard::job(root.clone(), None);
    assert!(has_any_entries(&root).is_err());
    fs::create_dir(&root).unwrap();
    assert!(!has_any_entries(&root).unwrap());
    let file = root.join("extracted");
    fs::write(&file, b"data").unwrap();
    assert!(has_any_entries(&root).unwrap());
    assert!(has_any_entries(&file).is_err());
}

#[test]
fn download_limit_rejects_oversized_headers_and_streams_without_leaving_files() {
    use super::verify_download::save_download_limited;
    use std::io::Read;

    let path = std::env::temp_dir().join(format!("galvault-asset-{}", Uuid::new_v4()));
    let _cleanup = TempPathGuard::file(path.clone());
    let mut unread = &b"12345"[..];
    let err = save_download_limited(&mut unread, Some(5), &path, 4, &mut |_, _| {
        panic!("长度已超限，不应开始下载")
    })
    .unwrap_err();
    assert!(err.contains("超过上限") && !path.exists(), "{err}");
    assert_eq!(unread, b"12345");

    for declared in [None, Some(4)] {
        let stream = (&b"1234"[..]).chain(&b"5"[..]);
        let err = save_download_limited(stream, declared, &path, 4, &mut |_, _| {}).unwrap_err();
        assert!(err.contains("超过上限") && !path.exists(), "{err}");
    }
    let bytes = save_download_limited(&b"1234"[..], Some(4), &path, 4, &mut |_, _| {}).unwrap();
    assert_eq!(bytes, 4);
    assert_eq!(fs::read(&path).unwrap(), b"1234");
}

#[test]
fn local_asset_rejects_oversized_source_and_a_growing_stream() {
    use std::io::Read;
    let root = std::env::temp_dir().join(format!("galvault-asset-{}", Uuid::new_v4()));
    let _cleanup = TempPathGuard::job(root.clone(), None);
    fs::create_dir(&root).unwrap();
    let src = root.join("asset.zip");
    let dst = root.join("staged.zip");
    fs::File::create(&src)
        .unwrap()
        .set_len(MAX_SINGLE_ASSET_DOWNLOAD_BYTES + 1)
        .unwrap();
    let err =
        copy_regular_file_stream_checked(&src, &dst, MAX_SINGLE_ASSET_DOWNLOAD_BYTES).unwrap_err();
    assert!(err.contains("超过上限") && !dst.exists(), "{err}");
    let mut written = Vec::new();
    let growing = (&b"1234"[..]).chain(&b"5"[..]);
    let err = verify_download::copy_asset_stream(growing, &mut written, &src, 4).unwrap_err();
    assert!(err.contains("超过上限"), "{err}");
    assert_eq!(written, b"1234");
}

#[test]
fn sandbox_output_limits_each_file_independently() {
    use archive_dotnet::SandboxCopyBudget;
    let root = std::env::temp_dir().join(format!("galvault-output-{}", Uuid::new_v4()));
    let _cleanup = TempPathGuard::job(root.clone(), None);
    let src = root.join("extracted");
    let dst = root.join("staged");
    fs::create_dir_all(src.join("nested")).unwrap();
    fs::create_dir_all(&dst).unwrap();
    let large = src.join("nested/large.dat");
    fs::File::create(&large)
        .unwrap()
        .set_len(MAX_SINGLE_ASSET_DOWNLOAD_BYTES + 1)
        .unwrap();
    let err = archive_dotnet::copy_clean_tree_to_staged(
        &src,
        &dst,
        Some(SandboxCopyBudget {
            file_limit: MAX_SINGLE_ASSET_DOWNLOAD_BYTES,
            remaining: archive_dotnet::MAX_ZIP_EXTRACT_TOTAL_BYTES,
        }),
    )
    .unwrap_err();
    assert!(
        err.contains("超过上限") && !dst.join("nested/large.dat").exists(),
        "{err}"
    );
    fs::write(&large, b"1234").unwrap();
    fs::write(src.join("second.dat"), b"abcd").unwrap();
    archive_dotnet::copy_clean_tree_to_staged(
        &src,
        &dst,
        Some(SandboxCopyBudget {
            file_limit: 4,
            remaining: 8,
        }),
    )
    .unwrap();
    assert_eq!(fs::read(dst.join("nested/large.dat")).unwrap(), b"1234");
    assert_eq!(fs::read(dst.join("second.dat")).unwrap(), b"abcd");
}

#[test]
fn rtp_copy_budget_is_shared_between_sibling_directories() {
    use archive_dotnet::{SandboxCopyBudget, copy_clean_tree_to_staged};
    assert_eq!(
        archive_dotnet::MAX_ZIP_EXTRACT_TOTAL_BYTES,
        2 * 1024 * 1024 * 1024
    );
    let root = std::env::temp_dir().join(format!("galvault-budget-{}", Uuid::new_v4()));
    let _cleanup = TempPathGuard::job(root.clone(), None);
    let src = root.join("extracted");
    for dir in ["Graphics", "Audio"] {
        fs::create_dir_all(src.join(dir)).unwrap();
        fs::write(src.join(dir).join("part.dat"), b"1234").unwrap();
    }
    for remaining in [7, 8] {
        let dst = root.join(remaining.to_string());
        fs::create_dir(&dst).unwrap();
        let result = copy_clean_tree_to_staged(
            &src,
            &dst,
            Some(SandboxCopyBudget {
                file_limit: 4,
                remaining,
            }),
        );
        let written = ["Graphics", "Audio"]
            .into_iter()
            .filter(|dir| dst.join(dir).join("part.dat").exists())
            .count();
        if remaining == 7 {
            assert!(result.unwrap_err().contains("累计大小超过上限"));
            assert_eq!(written, 1);
        } else {
            result.unwrap();
            assert_eq!(written, 2);
        }
    }
}

#[test]
fn oversized_receipt_stops_before_writing_or_replacing_module() {
    let root = std::env::temp_dir().join(format!("galvault-receipt-write-{}", Uuid::new_v4()));
    let _cleanup = TempPathGuard::job(root.clone(), None);
    let staged = root.join("staged");
    let vault = VaultLayout::new(root).unwrap();
    let manifest = load_embedded_manifest().unwrap();
    let entry = manifest.find_entry(RuntimeModuleId::SevenZipCli).unwrap();
    let dir = vault.runtime_pack_dir().join(entry.module_id.subdir_name());
    fs::create_dir_all(&dir).unwrap();
    fs::create_dir(&staged).unwrap();
    fs::write(dir.join("7z.exe"), b"prior").unwrap();
    fs::write(staged.join("7z.exe"), b"new").unwrap();
    let source = InstallSource {
        origin: RuntimeInstallOrigin::LocalImportUnverified,
        source_package_sha256: "a".repeat(64),
        authenticode_verified: false,
        authenticode_publisher: Some("a".repeat(MAX_RUNTIME_RECEIPT_BYTES as usize)),
    };
    let err = post_process_and_commit_module(
        &RuntimePackManager::new(),
        None,
        &vault,
        entry,
        &staged,
        source,
        || panic!("超限时不能提交"),
    )
    .unwrap_err();
    assert!(
        err.contains("运行库回执") && err.contains("超过上限"),
        "{err}"
    );
    assert!(!staged.join(RECEIPT_FILE_NAME).exists());
    assert_eq!(fs::read(staged.join("7z.exe")).unwrap(), b"new");
    assert_eq!(fs::read(dir.join("7z.exe")).unwrap(), b"prior");
}

#[test]
fn receipt_over_limit_is_corrupted_even_when_json_and_hashes_are_valid() {
    use super::sandbox_install::inspect_entry_with_receipt_limit;

    let root = std::env::temp_dir().join(format!("galvault-receipt-{}", Uuid::new_v4()));
    let _cleanup = TempPathGuard::job(root.clone(), None);
    let vault = VaultLayout::new(root).unwrap();
    let manifest = load_embedded_manifest().unwrap();
    let entry = manifest.find_entry(RuntimeModuleId::SevenZipCli).unwrap();
    let dir = vault.runtime_pack_dir().join(entry.module_id.subdir_name());
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("7z.exe"), b"fixture").unwrap();
    let receipt = RuntimeModuleReceipt {
        module_id: entry.module_id,
        version: entry.version.clone(),
        installed_at: String::new(),
        origin: RuntimeInstallOrigin::OfficialDownload,
        source_package_sha256: entry.expected_sha256.clone().unwrap(),
        authenticode_verified: false,
        authenticode_publisher: None,
        files: archive_dotnet::collect_module_files_readonly(&dir).unwrap(),
    };
    let json = serde_json::to_vec(&receipt).unwrap();
    let limit = json.len() as u64;
    fs::write(dir.join(RECEIPT_FILE_NAME), json).unwrap();
    assert_eq!(
        inspect_entry_with_receipt_limit(&vault, entry, limit)
            .unwrap()
            .verification_state,
        RuntimeVerificationState::Verified
    );
    assert_eq!(
        inspect_entry_with_receipt_limit(&vault, entry, limit - 1)
            .unwrap()
            .verification_state,
        RuntimeVerificationState::Corrupted
    );
}

#[test]
fn failed_restore_reports_original_failure_and_retained_backup_path() {
    for fail_migration in [true, false] {
        let root = std::env::temp_dir().join(format!("galvault-restore-{}", Uuid::new_v4()));
        let _cleanup = TempPathGuard::job(root.clone(), None);
        let staged = root.join("staged");
        let target = root.join("target");
        let backup = root.join(".bak-test");
        fs::create_dir_all(&target).unwrap();
        fs::create_dir_all(&staged).unwrap();
        fs::write(target.join("old"), b"original").unwrap();
        fs::write(staged.join("new"), b"new").unwrap();
        let err = sandbox_install::commit_staged_directory(
            &staged,
            &target,
            &backup,
            |from, to| {
                if from == staged && fail_migration {
                    return Err(std::io::Error::other("模拟迁入被拒绝"));
                }
                if from == backup {
                    return Err(std::io::Error::other("模拟恢复被拒绝"));
                }
                fs::rename(from, to)
            },
            || {
                assert!(!fail_migration && target.join("new").is_file());
                Err("模拟核验读取失败".into())
            },
        )
        .unwrap_err();
        let reason = if fail_migration {
            "模拟迁入被拒绝"
        } else {
            "模拟核验读取失败"
        };
        assert!(
            err.contains(reason) && err.contains("模拟恢复被拒绝"),
            "{err}"
        );
        assert!(err.contains(&backup.display().to_string()), "{err}");
        assert_eq!(fs::read(backup.join("old")).unwrap(), b"original");
        assert!(staged.join("new").is_file() && !target.exists());
    }
}

#[test]
fn installed_directory_readers_never_inspect_a_replacement_in_progress() {
    let root = std::env::temp_dir().join(format!("galvault-read-lock-{}", Uuid::new_v4()));
    let _cleanup = TempPathGuard::job(root.clone(), None);
    let vault = VaultLayout::new(root).unwrap();
    fs::create_dir_all(vault.runtime_pack_dir()).unwrap();
    let manager = RuntimePackManager::new();
    let id = RuntimeModuleId::SevenZipCli;
    let _staging = manager.reserve_module(id).unwrap();
    assert!(manager.verify_module(&vault, id).is_ok());
    let write = manager.modules[&id].installed.write().unwrap();
    assert!(manager.verify_module(&vault, id).is_err());
    assert!(manager.list_status(&vault).is_err());
    assert!(
        manager
            .verify_module(&vault, RuntimeModuleId::OpenAlSoft)
            .is_ok()
    );
    drop(write);
    assert!(manager.verify_module(&vault, id).is_ok());
}

#[test]
fn same_component_reentry_is_immediate_and_unwind_releases_registration() {
    let root = std::env::temp_dir().join(format!("galvault-module-lock-{}", Uuid::new_v4()));
    let _cleanup = TempPathGuard::job(root.clone(), None);
    let vault = VaultLayout::new(root).unwrap();
    let manager = RuntimePackManager::new();
    let busy_id = RuntimeModuleId::SevenZipCli;
    let other_id = RuntimeModuleId::OpenAlSoft;
    let busy = manager.reserve_module(busy_id).unwrap();
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let err = manager.uninstall_module(&vault, busy_id).unwrap_err();
                assert!(err.contains("正在处理中"), "{err}");
                assert_eq!(
                    manager
                        .uninstall_module(&vault, other_id)
                        .unwrap()
                        .verification_state,
                    RuntimeVerificationState::NotInstalled
                );
            })
            .join()
            .unwrap();
    });
    drop(busy);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = manager.reserve_module(busy_id).unwrap();
        panic!("模拟运行库操作异常");
    }));
    assert!(panicked.is_err());
    assert!(manager.reserve_module(busy_id).is_ok());
}

#[test]
fn dotnet_peer_integrity_checks_the_copy_that_will_be_committed() {
    let root = std::env::temp_dir().join(format!("galvault-dotnet-peer-{}", Uuid::new_v4()));
    let _cleanup = TempPathGuard::job(root.clone(), None);
    let existing = root.join("existing");
    let staged = root.join("staged");
    fs::create_dir_all(existing.join("x86")).unwrap();
    fs::create_dir_all(staged.join("x86")).unwrap();
    let manifest = load_embedded_manifest().unwrap();
    let entry = manifest.find_entry(RuntimeModuleId::DotNetXna).unwrap();
    for (arch, peer) in [
        (DotNetPeerArch::X86, "x86/hostfxr.dll"),
        (DotNetPeerArch::X64, "hostfxr.dll"),
    ] {
        fs::write(existing.join(peer), b"original").unwrap();
        let receipt = RuntimeModuleReceipt {
            module_id: entry.module_id,
            version: entry.version.clone(),
            installed_at: String::new(),
            origin: RuntimeInstallOrigin::OfficialDownload,
            source_package_sha256: entry.expected_sha256.clone().unwrap(),
            authenticode_verified: true,
            authenticode_publisher: Some(MICROSOFT_PUBLISHER_ORG.to_string()),
            files: vec![RuntimeFileDigest {
                relative_path: peer.to_string(),
                size_bytes: 8,
                sha256: compute_file_sha256_hex(&existing.join(peer)).unwrap(),
            }],
        };
        fs::write(
            existing.join(RECEIPT_FILE_NAME),
            serde_json::to_vec(&receipt).unwrap(),
        )
        .unwrap();
        fs::write(staged.join(peer), b"modified").unwrap();
        let err = verify_existing_dotnet_peer_arch_integrity(&existing, &staged, entry, arch)
            .unwrap_err();
        assert!(err.contains("摘要不符"), "{err}");

        fs::write(staged.join(peer), b"original").unwrap();
        fs::write(existing.join(peer), b"modified").unwrap();
        verify_existing_dotnet_peer_arch_integrity(&existing, &staged, entry, arch).unwrap();
    }
}

#[test]
#[cfg(windows)]
fn extraction_scripts_propagate_child_failures_and_allow_only_tool_specific_codes() {
    use RuntimeModuleId::{LocaleEmulator, RpgMakerXpRtp, SevenZipCli};
    let manifest = load_embedded_manifest().unwrap();
    // 保留实际的 CP932 解码、路径验证与安装器探测，只将 ZIP、EXE 和解压目标替换为内存数据。
    const MOCKS: &str = r"
        function New-Item {}
        function Remove-Item {}
        function Copy-Item($Path, $Exclude) {
            if ($Path) { $script:copies += $Path }
            if ($Path -and $Path -ne 'C:\Windows\Temp\gv_rtp_zip\*' -and ($Exclude -join ',') -ne 'unins*.exe,unins*.dat') {
                throw '收集素材时必须排除卸载器'
            }
        }
        function Test-Path($LiteralPath) { $LiteralPath -in 'C:\RTP', 'C:\Program Files\Common Files\KADOKAWA' }
        function Get-ItemProperty($LiteralPath, $Name) {
            $script:registryReads += $LiteralPath
            if ($hasRegistry -and $LiteralPath -eq 'HKLM:\SOFTWARE\WOW6432Node\Enterbrain\RGSS\RTP' -and $Name -eq 'Standard') {
                [pscustomobject]@{Standard='C:\RTP'}
            }
        }
        function Expand-Archive { throw 'CP932 可用时不应回退' }
        function New-MemoryZip($encoding) {
            $buffer = [IO.MemoryStream]::new()
            $mode = [IO.Compression.ZipArchiveMode]::Create
            $writer = [IO.Compression.ZipArchive]::new($buffer, $mode, $true, [Text.Encoding]::GetEncoding(932))
            foreach ($item in $names) {
                $entry = $writer.CreateEntry($item)
                if (!$item.EndsWith('/')) {
                    $stream = $entry.Open()
                    $stream.WriteByte(1)
                    $stream.Dispose()
                }
            }
            $writer.Dispose()
            $buffer.Position = 0
            [IO.Compression.ZipArchive]::new($buffer, [IO.Compression.ZipArchiveMode]::Read, $false, $encoding)
        }
        function Get-ChildItem {
            param($Path, $LiteralPath, $Filter, [switch]$Recurse, [switch]$File)
            if ($LiteralPath -eq 'C:\RTP') { '素材目录' }
            if ($hasGraphics -and $LiteralPath -contains ($outDir + '\Graphics')) { 'Windowskins' }
            if ($Filter -and $LiteralPath -eq 'C:\Windows\Temp\gv_rtp_zip') {
                foreach ($path in $targets) {
                    if ($path -like $Filter) { [pscustomobject]@{ FullName=$path; Name=[IO.Path]::GetFileName($path) } }
                }
            }
        }
        function Start-Process {
            param($FilePath,$ArgumentList,[switch]$Wait,[switch]$PassThru)
            if (-not ($Wait -and $PassThru)) { throw '缺少等待或退出码' }
            Write-Host ('args=' + ($ArgumentList -join ' '))
            $script:called = $true
            [pscustomobject]@{ ExitCode=$childCode }
        }
    ";
    for (id, name, nested, marker, code, expected) in [
        (SevenZipCli, "7z.exe", "", "", 2, 2),
        (SevenZipCli, "7z.exe", "", "", 3010, 3010),
        (LocaleEmulator, "setup.exe", "", "", 8, 8),
        (RpgMakerXpRtp, "setup.exe", "", "", 1603, 1603),
        (RpgMakerXpRtp, "setup.exe", "", "Inno Setup", 3010, 0),
        (RpgMakerXpRtp, "setup.exe", "", "InstallShield", 0, 0),
        (RpgMakerXpRtp, "setup.msi", "", "", 1603, 1603),
        (RpgMakerXpRtp, "setup.msi", "", "", 3010, 0),
        (RpgMakerXpRtp, "local.zip", "Setup.msi", "", 1603, 1603),
        (RpgMakerXpRtp, "local.zip", "Setup.msi", "", 3010, 0),
        (RpgMakerXpRtp, "local.zip", "Setup.exe", "Inno Setup", 7, 7),
        (RpgMakerXpRtp, "local.zip", "Setup.exe", "Inno Setup", 0, 0),
        (RpgMakerXpRtp, "local.zip", "", "", 0, 0),
    ] {
        let command =
            build_sandbox_extraction_command(manifest.find_entry(id).unwrap(), &[name.into()]);
        let body = command
            .split_once("-Command \"")
            .unwrap()
            .1
            .strip_suffix('"')
            .unwrap();
        assert!(!body.contains('"'));
        let body = body
            .replace("[IO.File]::OpenRead($exePath)", "[IO.MemoryStream]::new($headerBytes)")
            .replace("[IO.Compression.ZipFile]::Open($zipPath, [IO.Compression.ZipArchiveMode]::Read, $encoding)", "(New-MemoryZip $encoding)")
            .replace("[IO.File]::Open($target, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)", "[IO.MemoryStream]::new(); $script:targets += $target")
            .replace("$remaining = 2GB", "$remaining = $budget");
        assert!(!body.contains("[IO.File]") && !body.contains("[IO.Compression.ZipFile"));
        let encoding = if nested.is_empty() {
            "ASCII"
        } else {
            "Unicode"
        };
        let script = format!(
            r"{MOCKS}
            $childCode = {code}
            $headerBytes = [Text.Encoding]::{encoding}.GetBytes('MZ {marker}')
            $registryReads = @()
            $copies = @()
            $hasRegistry = '{marker}' -eq 'Inno Setup'
            $hasGraphics = '{nested}' -eq 'Setup.exe'
            $targets = @()
            $budget = 2GB
            $names = @('RTP/利用規約.txt','RTP/Setup-1.bin','RTP/{nested}','RTP/Graphics/Windowskins/001-Blue01.png')
            {body}
            if ('{name}' -eq 'local.zip') {{
                $root = 'C:\Windows\Temp\gv_rtp_zip\RTP\'
                foreach ($file in '利用規約.txt','Setup-1.bin','{nested}') {{
                    if ($file -and ($root + $file) -notin $targets) {{ throw '日文文件名或相对路径丢失' }}
                }}
                $names = @('../gv_rtp_zip_other/bad')
                try {{ Expand-RtpZip 'mock.zip' $zipDir; throw '漏拦截' }}
                catch {{ if ($_.Exception.Message -ne 'RTP ZIP 条目越界') {{ throw }} }}
                $names = @('a/one','b/two')
                $budget = 2
                Expand-RtpZip 'mock.zip' $zipDir
                $budget = 1
                try {{ Expand-RtpZip 'mock.zip' $zipDir; throw '漏拦截累计超限' }}
                catch {{ if ($_.Exception.Message -ne 'RTP ZIP 单文件或累计大小超过上限') {{ throw }} }}
            }}
            if ('{name}' -eq 'local.zip' -and !'{nested}') {{
                if ($called -or 'C:\Windows\Temp\gv_rtp_zip\*' -notin $copies) {{ throw '纯素材 ZIP 必须直接复制' }}
            }} elseif (!$called) {{ throw '未执行模拟安装器' }}
            if ($hasRegistry) {{
                if ($registryReads.Count -ne 1 -or 'C:\RTP\*' -notin $copies) {{ throw '未优先收集注册表目录' }}
            }} elseif ($registryReads.Count -ne 3) {{ throw '未查询全部注册表候选' }}
            $fallback = 'C:\Program Files\Common Files\KADOKAWA\*' -in $copies
            if ($fallback -ne (!$hasRegistry -or !$hasGraphics)) {{ throw '候选目录回退错误' }}
            exit 0"
        );
        let output = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected),
            "{name} {nested} {marker} 退出 {code}：{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let args = match marker {
            "Inno Setup" => "args=/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-",
            "InstallShield" => "args=/s /v/qn",
            _ if name.ends_with(".msi") => {
                r#"args=/a "C:\GalVault\Input\setup.msi" /qn TARGETDIR="C:\GalVault\Profile\extracted""#
            }
            _ if nested.ends_with(".msi") => {
                r#"args=/a "C:\Windows\Temp\gv_rtp_zip\RTP\Setup.msi" /qn TARGETDIR="C:\GalVault\Profile\extracted""#
            }
            _ if id.is_rpg_maker_rtp() && name.ends_with(".exe") => {
                r"args=/S /V/qn /D=C:\GalVault\Profile\extracted"
            }
            _ => continue,
        };
        assert!(stdout.lines().any(|line| line == args), "{stdout}");
    }
}

#[test]
fn vcredist_dx9_checks_child_exit_codes_before_collecting_dlls() {
    let manifest = load_embedded_manifest().unwrap();
    let entry = manifest.find_entry(RuntimeModuleId::VcRedistDx9).unwrap();
    let command = build_sandbox_extraction_command(entry, &[]);
    let (_, command) = command.split_once("-Command \"").unwrap();
    let command = command.strip_suffix('"').unwrap();
    // 替换全部文件系统和子进程操作，只在本机执行退出码分支。
    for (installer, failed_step, child_code, expected_code) in [
        ("vc_redist.x64.exe", "vc_redist.x64.exe", 0, 0),
        ("vc_redist.x86.exe", "vc_redist.x86.exe", 3010, 0),
        ("vc_redist.x86.exe", "vc_redist.x86.exe", 1638, 0),
        ("vc_redist.x64.exe", "vc_redist.x64.exe", -2147023258, 0),
        ("vc_redist.x86.exe", "vc_redist.x86.exe", 1603, 1603),
        (
            "directx_Jun2010_redist.exe",
            "directx_Jun2010_redist.exe",
            7,
            7,
        ),
        ("directx_Jun2010_redist.exe", "DXSETUP.exe", 9, 9),
    ] {
        let script = format!(
            concat!(
                "function New-Item {{ }}; function Get-ChildItem {{ }}; ",
                "function Copy-Item {{ }}; ",
                "function Test-Path {{ param($LiteralPath,$PathType) ",
                "return $LiteralPath.EndsWith('{0}') -or $LiteralPath.EndsWith('DXSETUP.exe') }}; ",
                "function Start-Process {{ param($FilePath,$ArgumentList,[switch]$Wait,[switch]$PassThru) ",
                "if (-not ($Wait -and $PassThru)) {{ throw '缺少子进程退出码' }}; ",
                "$code = if ($FilePath.EndsWith('{1}')) {{ {2} }} else {{ 0 }}; ",
                "[pscustomobject]@{{ ExitCode = $code }} }}; ",
                "{3}; exit 0"
            ),
            installer, failed_step, child_code, command
        );
        let output = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected_code),
            "{failed_step} 退出 {child_code}：{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
