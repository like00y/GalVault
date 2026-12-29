use std::collections::HashMap;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::sync::{Arc, Weak};

use galvault_core::{VaultLayout, normalize_host_path};
use sha2::{Digest, Sha256};
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
use windows::Win32::System::Threading::CreateMutexW;
use windows::core::PCWSTR;

#[derive(Clone)]
pub(crate) struct VaultAccess {
    pub(crate) current: VaultLayout,
    pub(crate) generation: u64,
    current_key: String,
    // 切库准备阶段同时持有新旧锁，避免在配置落盘前释放旧库。
    locks: HashMap<String, Arc<OwnedHandle>>,
    // 慢读仍持有旧库的进程间锁。切回时复用本进程的句柄，弱引用不会延长占用。
    asset_locks: HashMap<String, Weak<OwnedHandle>>,
}

impl VaultAccess {
    pub(crate) fn new(current: VaultLayout) -> Result<Self, String> {
        let current_key = Self::key(&current)?;
        let handle = Self::open(&current, &current_key)?;
        Ok(Self {
            locks: HashMap::from([(current_key.clone(), handle)]),
            asset_locks: HashMap::new(),
            generation: 0,
            current_key,
            current,
        })
    }

    fn key(vault: &VaultLayout) -> Result<String, String> {
        let normalized = normalize_host_path(vault.root()).map_err(|e| e.to_string())?;
        Ok(normalized.to_string_lossy().to_lowercase())
    }

    fn open(vault: &VaultLayout, key: &str) -> Result<Arc<OwnedHandle>, String> {
        open_vault_mutex(key)
            .map(Arc::new)
            .map_err(|e| format!("无法独占打开 Vault {:?}：{e}", vault.root()))
    }

    pub(crate) fn lock(&mut self, vault: &VaultLayout) -> Result<(String, bool), String> {
        let key = Self::key(vault)?;
        if self.locks.contains_key(&key) {
            return Ok((key, false));
        }
        let handle = match self.asset_locks.get(&key).and_then(Weak::upgrade) {
            Some(handle) => handle,
            None => Self::open(vault, &key)?,
        };
        self.locks.insert(key.clone(), handle);
        Ok((key, true))
    }

    pub(crate) fn select(&mut self, vault: VaultLayout, key: String) {
        if !self.is_current(&key) {
            self.generation = self.generation.wrapping_add(1);
        }
        self.locks.retain(|locked, _| *locked == key);
        self.asset_locks
            .retain(|_, handle| handle.strong_count() > 0);
        self.current = vault;
        self.current_key = key;
    }

    pub(crate) fn is_current(&self, key: &str) -> bool {
        self.current_key == key
    }

    pub(crate) fn pin_asset(&mut self) -> (VaultLayout, Arc<OwnedHandle>, u64) {
        let (vault, handle) = self.pin_current();
        self.asset_locks
            .insert(self.current_key.clone(), Arc::downgrade(&handle));
        (vault, handle, self.generation)
    }

    pub(crate) fn pin_current(&self) -> (VaultLayout, Arc<OwnedHandle>) {
        (
            self.current.clone(),
            Arc::clone(&self.locks[&self.current_key]),
        )
    }
}

fn open_vault_mutex(key: &str) -> Result<OwnedHandle, String> {
    let hash = Sha256::digest(key.as_bytes());
    open_named_mutex(
        &format!("Global\\GalVault_Vault_{hash:x}"),
        "已有 GalVault 实例占用该 Vault",
    )
}

#[allow(unsafe_code)]
pub(crate) fn open_named_mutex(name: &str, already_exists: &str) -> Result<OwnedHandle, String> {
    let name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: 名称以 NUL 结尾且在调用期间有效。以对象是否已存在判定锁占用，无线程所有权。
    let handle =
        unsafe { CreateMutexW(None, false, PCWSTR(name.as_ptr())) }.map_err(|e| e.to_string())?;
    // SAFETY: 紧接 CreateMutexW 读取线程错误码，再将有效句柄唯一移交给 OwnedHandle。
    let (status, handle) = unsafe { (GetLastError(), OwnedHandle::from_raw_handle(handle.0)) };
    if status == ERROR_ALREADY_EXISTS {
        return Err(already_exists.to_string());
    }
    Ok(handle)
}
