//! 只读 Spec 映射中的一次性解压密码。宿主按当前用户创建文件，9P 以该用户身份读取。

use std::fs::{self, File};
use std::io::Write;
use std::mem::size_of_val;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};

use galvault_core::ensure_no_reparse_points_in_path;
use galvault_core::protocol::{ARCHIVE_PASSWORD_FILENAME, validate_seven_zip_password};
use windows::Win32::Foundation::{BOOL, GENERIC_WRITE, HANDLE};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, DACL_SECURITY_INFORMATION,
    EqualSid, GetAce, GetKernelObjectSecurity, GetSecurityDescriptorControl,
    GetSecurityDescriptorDacl, GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor,
    PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
    SetSecurityDescriptorControl, SetSecurityDescriptorDacl, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, FILE_ALL_ACCESS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_NONE,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::PCWSTR;

use crate::sandbox_lifecycle::SandboxLease;

pub(super) struct PasswordFile<'a> {
    path: PathBuf,
    lease: &'a SandboxLease,
}

impl<'a> PasswordFile<'a> {
    pub(super) fn create(
        dir: &Path,
        password: Option<&str>,
        lease: &'a SandboxLease,
    ) -> Result<Option<Self>, String> {
        let Some(password) = password.filter(|p| !p.is_empty()) else {
            return Ok(None);
        };
        validate_seven_zip_password(password)?;
        let path = dir.join(ARCHIVE_PASSWORD_FILENAME);
        ensure_no_reparse_points_in_path(&path).map_err(|e| format!("密码文件路径不安全：{e}"))?;
        let file = with_current_user(|sid| create_private_file(&path, sid))
            .map_err(|e| format!("创建独占解压密码文件失败：{e}"))?;
        // 先登记守卫，再校验和写入。提前返回时先关闭独占句柄，再由守卫清理。
        let guard = Self { path, lease };
        let mut file = file;
        ensure_no_reparse_points_in_path(&guard.path).map_err(|e| e.to_string())?;
        if !with_current_user(|sid| has_private_dacl(&file, sid)).unwrap_or(false) {
            return Err("无法确认当前用户独占的密码文件权限，请使用支持文件权限的保险库".into());
        }
        file.write_all(password.as_bytes())
            .map_err(|e| format!("写入解压密码文件失败：{e}"))?;
        Ok(Some(guard))
    }
}

impl Drop for PasswordFile<'_> {
    fn drop(&mut self) {
        if remove_password(&self.path).is_err() {
            // 异常中断时 9P 读句柄可能还在，映射释放后先重试覆写，再清理工作目录。
            let path = std::mem::take(&mut self.path);
            self.lease.cleanup_after_stop(move || {
                if let Err(err) = remove_password(&path) {
                    eprintln!("清理解压密码文件失败：{err}");
                }
            });
        }
    }
}

pub(crate) fn remove_password(path: &Path) -> Result<(), String> {
    ensure_no_reparse_points_in_path(path).map_err(|e| e.to_string())?;
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
        Ok(_) => crate::sentinel::zero_overwrite_and_remove_file(path),
    }
}

#[allow(unsafe_code)]
fn with_current_user<T>(
    run: impl FnOnce(PSID) -> windows::core::Result<T>,
) -> windows::core::Result<T> {
    // TokenUser 的 SID 指向对齐的查询缓冲区，仅在本次回调内借用。
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
        let token = OwnedHandle::from_raw_handle(token.0);
        let mut buf = [0usize; 32];
        let mut len = 0;
        GetTokenInformation(
            HANDLE(token.as_raw_handle()),
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            size_of_val(&buf) as u32,
            &mut len,
        )?;
        run((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

#[allow(unsafe_code)]
fn create_private_file(path: &Path, sid: PSID) -> windows::core::Result<File> {
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // ACL 只含一条当前用户允许项。受保护的安全描述符在创建时生效，不留继承权限窗口。
    unsafe {
        let mut acl_buf = [0u32; 32];
        let acl = acl_buf.as_mut_ptr().cast::<ACL>();
        InitializeAcl(acl, size_of_val(&acl_buf) as u32, ACL_REVISION)?;
        AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS.0, sid)?;
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let sd = PSECURITY_DESCRIPTOR(std::ptr::addr_of_mut!(descriptor).cast());
        InitializeSecurityDescriptor(sd, 1)?;
        SetSecurityDescriptorDacl(sd, true, Some(acl), false)?;
        SetSecurityDescriptorControl(sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED)?;
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: BOOL(0),
        };
        let handle = CreateFileW(
            PCWSTR(name.as_ptr()),
            GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            Some(&attrs),
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )?;
        Ok(File::from_raw_handle(handle.0))
    }
}

#[allow(unsafe_code)]
fn has_private_dacl(file: &File, sid: PSID) -> windows::core::Result<bool> {
    // 从实际文件句柄回读，拒绝不支持受保护 DACL 的卷。所有指针只在缓冲区存活时使用。
    unsafe {
        let mut buf = [0usize; 64];
        let sd = PSECURITY_DESCRIPTOR(buf.as_mut_ptr().cast());
        let mut len = 0;
        GetKernelObjectSecurity(
            HANDLE(file.as_raw_handle()),
            DACL_SECURITY_INFORMATION.0,
            sd,
            size_of_val(&buf) as u32,
            &mut len,
        )?;
        let (mut control, mut revision) = (0, 0);
        GetSecurityDescriptorControl(sd, &mut control, &mut revision)?;
        let (mut present, mut defaulted) = (BOOL(0), BOOL(0));
        let mut acl = std::ptr::null_mut();
        GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted)?;
        if control & SE_DACL_PROTECTED.0 == 0
            || !present.as_bool()
            || acl.is_null()
            || (*acl).AceCount != 1
        {
            return Ok(false);
        }
        let mut ace = std::ptr::null_mut();
        GetAce(acl, 0, &mut ace)?;
        let ace = &*ace.cast::<ACCESS_ALLOWED_ACE>();
        Ok(ace.Header.AceType == 0
            && ace.Header.AceFlags == 0
            && ace.Mask == FILE_ALL_ACCESS.0
            && EqualSid(
                sid,
                PSID(std::ptr::addr_of!(ace.SidStart).cast_mut().cast()),
            )
            .is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_file_is_private_exclusive_and_removed_on_unwind() {
        let dir = std::env::temp_dir().join(format!("gv-password-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join(ARCHIVE_PASSWORD_FILENAME);
        let result = std::panic::catch_unwind(|| {
            let lease = crate::isolated_importer::IsolatedImportManager::new()
                .coordinator
                .reserve(crate::SandboxTaskKind::IsolatedImport, None)
                .unwrap();
            for password in [None, Some("")] {
                assert!(
                    PasswordFile::create(&dir, password, &lease)
                        .unwrap()
                        .is_none()
                );
                assert!(!path.exists());
            }
            let _guard = PasswordFile::create(&dir, Some(" 一次性密码 "), &lease)
                .unwrap()
                .unwrap();
            assert!(PasswordFile::create(&dir, Some("覆盖"), &lease).is_err());
            let file = File::open(&path).unwrap();
            assert!(with_current_user(|sid| has_private_dacl(&file, sid)).unwrap());
            assert_eq!(fs::read_to_string(&path).unwrap(), " 一次性密码 ");
            panic!("模拟执行中断");
        });
        assert_eq!(
            result.unwrap_err().downcast_ref::<&str>(),
            Some(&"模拟执行中断")
        );
        assert!(!path.exists());
        fs::remove_dir(dir).unwrap();
    }
}
