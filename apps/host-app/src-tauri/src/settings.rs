//! 全局客户端设置持久化与环境变量覆盖（严格遵循懒初始化原则）。
//!
//! 仅在用户显式调用保存设置或实际导入游戏时落盘创建目录，首次纯启动/读取绝不污染磁盘。

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use galvault_core::{
    DEFAULT_VAULT_PATH, GpuMode, MappedFolderSpec, SANDBOX_RUNTIME_DIR, VaultLayout,
    normalize_host_path, validate_mapped_folder,
};
use serde::{Deserialize, Serialize};

/// 覆盖客户端配置目录（存放 `settings.json`）的环境变量名，供自动化隔离测试使用。
pub const ENV_CONFIG_DIR: &str = "GALVAULT_CONFIG_DIR";

fn custom_config_dir(value: Option<&str>) -> Option<PathBuf> {
    value
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
}

pub(crate) fn resolve_config_dir(
    custom: Option<&str>,
    system: impl FnOnce() -> Result<PathBuf, String>,
) -> Result<PathBuf, String> {
    if let Some(path) = custom_config_dir(custom) {
        return Ok(path);
    }
    let dir = system().map_err(|err| {
        format!(
            "无法解析系统配置目录，已中止初始化。可通过 {ENV_CONFIG_DIR} 指定配置目录。原因：{err}"
        )
    })?;
    if dir.as_os_str().is_empty() {
        return Err("系统配置目录为空，已中止初始化".into());
    }
    Ok(dir)
}

#[test]
fn config_resolution_requires_a_real_directory_source_and_prefers_override() {
    for custom in [None, Some("  ")] {
        let err = resolve_config_dir(custom, || Err("模拟系统目录不可用".into())).unwrap_err();
        assert!(
            err.contains(ENV_CONFIG_DIR) && err.contains("模拟系统目录不可用"),
            "{err}"
        );
    }
    assert!(resolve_config_dir(None, || Ok(PathBuf::new())).is_err());
    let explicit = resolve_config_dir(Some("  指定配置目录  "), || {
        panic!("显式指定后不应查询系统路径")
    })
    .unwrap();
    assert_eq!(explicit, PathBuf::from("指定配置目录"));
}

/// 覆盖默认保险库根目录（`vaultPath`）的环境变量名，供自动化隔离测试使用。
pub const ENV_VAULT_PATH: &str = "GALVAULT_VAULT_PATH";

pub(crate) fn vault_path_override() -> Option<String> {
    std::env::var(ENV_VAULT_PATH)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub(crate) fn ensure_vault_path_matches_override(
    requested: &str,
    pinned: &str,
) -> Result<(), String> {
    let pinned = normalize_host_path(Path::new(pinned)).map_err(|e| e.to_string())?;
    if normalize_host_path(Path::new(requested.trim())).is_ok_and(|path| {
        path.to_string_lossy().to_lowercase() == pinned.to_string_lossy().to_lowercase()
    }) {
        Ok(())
    } else {
        Err(format!(
            "当前保险库路径由环境变量 {ENV_VAULT_PATH} 固定，无法在运行期切换。"
        ))
    }
}

/// 客户端设置文件名。
pub const SETTINGS_FILE_NAME: &str = "settings.json";

/// 允许的主题模式枚举值。
pub const VALID_THEME_MODES: [&str; 3] = ["dark", "light", "system"];

fn default_theme_mode() -> String {
    "system".to_string()
}

const fn default_auto_hide_sandbox_taskbar() -> bool {
    true
}

/// 允许的书架视图模式枚举值。
pub const VALID_SHELF_VIEW_MODES: [&str; 3] = ["shelf3d", "grid", "list"];

/// 全局客户端配置 DTO（前后端 `camelCase` JSON 契约）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub vault_path: String,
    #[serde(default = "default_theme_mode")]
    pub theme_mode: String,
    pub shelf_view_mode: String,
    #[serde(default)]
    pub default_gpu_mode: GpuMode,
    #[serde(default = "default_auto_hide_sandbox_taskbar")]
    pub auto_hide_sandbox_taskbar: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        let vault_path = vault_path_override().unwrap_or_else(|| DEFAULT_VAULT_PATH.to_string());

        Self {
            vault_path,
            theme_mode: default_theme_mode(),
            shelf_view_mode: "shelf3d".to_string(),
            default_gpu_mode: GpuMode::AutoVgpu,
            auto_hide_sandbox_taskbar: default_auto_hide_sandbox_taskbar(),
        }
    }
}

impl AppSettings {
    /// 校验配置合法性并规范化 `vault_path`（纯内存词法与祖先校验，不在磁盘创建保险库目录）。
    pub fn validate_and_normalize(&self) -> Result<Self, String> {
        if !VALID_THEME_MODES.contains(&self.theme_mode.as_str()) {
            return Err(format!(
                "无效的主题模式 {:?}（仅支持 dark / light / system）",
                self.theme_mode
            ));
        }

        if !VALID_SHELF_VIEW_MODES.contains(&self.shelf_view_mode.as_str()) {
            return Err(format!(
                "无效的书架视图模式 {:?}（仅支持 shelf3d / grid / list）",
                self.shelf_view_mode
            ));
        }

        let trimmed_vault = self.vault_path.trim();
        if trimmed_vault.is_empty() {
            return Err("保险库路径 vaultPath 不能为空".to_string());
        }

        let layout = VaultLayout::new(trimmed_vault).map_err(|e| e.to_string())?;
        if layout.root().parent().is_none() {
            return Err("保险库路径不能是磁盘根目录".to_string());
        }

        // 复用 galvault-core 的挂载防线：确保该 Vault 下的 RuntimePack 合法可挂载
        // （自动拦截磁盘根目录、C:\Windows、普通 C:\Users 个人目录等违规位置）
        validate_mapped_folder(&MappedFolderSpec {
            host_folder: layout.runtime_pack_dir(),
            sandbox_folder: SANDBOX_RUNTIME_DIR.to_string(),
            read_only: true,
        })
        .map_err(|e| format!("保险库路径不符合安全隔离要求：{e}"))?;

        Ok(Self {
            vault_path: layout.root().to_string_lossy().into_owned(),
            theme_mode: self.theme_mode.clone(),
            shelf_view_mode: self.shelf_view_mode.clone(),
            default_gpu_mode: self.default_gpu_mode,
            auto_hide_sandbox_taskbar: self.auto_hide_sandbox_taskbar,
        })
    }

    /// 基于当前配置构造 `VaultLayout`（不触发磁盘目录创建）。
    pub fn vault_layout(&self) -> Result<VaultLayout, String> {
        VaultLayout::new(self.vault_path.trim()).map_err(|e| e.to_string())
    }
}

/// 客户端 `settings.json` 存储管理器。
#[derive(Debug, Clone)]
pub struct SettingsStore {
    default_config_dir: PathBuf,
}

impl SettingsStore {
    /// 使用默认客户端配置目录创建存储管理器（运行时若设置了 `GALVAULT_CONFIG_DIR` 则优先使用环境变量）。
    pub fn new(default_config_dir: impl Into<PathBuf>) -> Self {
        Self {
            default_config_dir: default_config_dir.into(),
        }
    }

    /// 解析当前生效的配置目录路径。
    pub fn effective_config_dir(&self) -> PathBuf {
        custom_config_dir(std::env::var(ENV_CONFIG_DIR).ok().as_deref())
            .unwrap_or_else(|| self.default_config_dir.clone())
    }

    /// 返回 `settings.json` 完整路径。
    pub fn settings_file_path(&self) -> PathBuf {
        self.effective_config_dir().join(SETTINGS_FILE_NAME)
    }

    /// 读取当前生效的应用配置（懒加载：若文件不存在则返回默认值，不在磁盘创建任何目录）。
    pub fn load(&self) -> Result<AppSettings, String> {
        let file_path = self.settings_file_path();
        let mut settings = if file_path.is_file() {
            let raw = fs::read_to_string(&file_path)
                .map_err(|e| format!("读取客户端配置文件 {:?} 失败：{e}", file_path))?;
            serde_json::from_str::<AppSettings>(&raw)
                .map_err(|e| format!("解析客户端配置文件 {:?} 失败：{e}", file_path))?
        } else {
            AppSettings::default()
        };

        // 若外部显式指定了 GALVAULT_VAULT_PATH 环境变量，优先覆盖 vaultPath
        if let Some(env_vault) = vault_path_override() {
            settings.vault_path = env_vault;
        }

        settings.validate_and_normalize()
    }

    /// 校验并原子保存 `settings.json` 到客户端配置目录。
    pub fn save(&self, settings: &AppSettings) -> Result<AppSettings, String> {
        let normalized = settings.validate_and_normalize()?;
        let config_dir = self.effective_config_dir();
        fs::create_dir_all(&config_dir)
            .map_err(|e| format!("创建客户端配置目录 {:?} 失败：{e}", config_dir))?;

        let target_path = config_dir.join(SETTINGS_FILE_NAME);
        let temp_path = config_dir.join(format!("settings-{}.tmp", uuid::Uuid::new_v4()));
        let payload = serde_json::to_string_pretty(&normalized)
            .map_err(|e| format!("序列化客户端配置失败：{e}"))?;

        let mut temp = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .map_err(|e| format!("创建临时配置文件 {temp_path:?} 失败：{e}"))?;
        let written = temp
            .write_all(payload.as_bytes())
            .and_then(|()| temp.sync_all());
        drop(temp);
        let replaced = written.and_then(|()| fs::rename(&temp_path, &target_path));
        if let Err(err) = replaced {
            let _ = fs::remove_file(&temp_path);
            return Err(format!("原子保存客户端配置 {target_path:?} 失败：{err}"));
        }

        Ok(normalized)
    }
}

/// 供只读路径判断目标保险库数据库是否已在磁盘初始化。
pub fn is_vault_db_initialized(vault: &VaultLayout) -> bool {
    Path::new(&vault.db_path()).is_file()
}

#[cfg(test)]
mod tests {
    use super::{AppSettings, SettingsStore};

    #[test]
    fn new_and_legacy_settings_auto_hide_sandbox_taskbar() {
        assert!(AppSettings::default().auto_hide_sandbox_taskbar);
        let legacy: AppSettings =
            serde_json::from_str(r#"{"vaultPath":"C:/GalVaultTest","shelfViewMode":"list"}"#)
                .unwrap();
        assert!(legacy.auto_hide_sandbox_taskbar);
    }

    #[test]
    fn disabled_taskbar_auto_hide_survives_normalization_and_storage() {
        let root = std::env::temp_dir().join(format!("galvault-settings-{}", uuid::Uuid::new_v4()));
        let store = SettingsStore::new(&root);
        assert_eq!(store.effective_config_dir(), root);
        let settings = AppSettings {
            vault_path: root.join("vault").to_string_lossy().into_owned(),
            auto_hide_sandbox_taskbar: false,
            ..AppSettings::default()
        };
        assert!(
            !settings
                .validate_and_normalize()
                .unwrap()
                .auto_hide_sandbox_taskbar
        );
        assert!(!store.save(&settings).unwrap().auto_hide_sandbox_taskbar);
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(store.settings_file_path()).unwrap()).unwrap();
        assert_eq!(saved["autoHideSandboxTaskbar"], false);
        assert!(!store.load().unwrap().auto_hide_sandbox_taskbar);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn new_and_missing_theme_modes_follow_the_system() {
        assert_eq!(AppSettings::default().theme_mode, "system");
        let settings: AppSettings =
            serde_json::from_str(r#"{"vaultPath":"C:/GalVaultTest","shelfViewMode":"list"}"#)
                .unwrap();
        assert_eq!(settings.theme_mode, "system");
        assert_eq!(settings.shelf_view_mode, "list");
    }

    #[test]
    fn saved_theme_modes_are_preserved() {
        for mode in ["dark", "light", "system"] {
            let settings: AppSettings = serde_json::from_value(serde_json::json!({
                "vaultPath": "C:/GalVaultTest",
                "shelfViewMode": "grid",
                "themeMode": mode
            }))
            .unwrap();
            assert_eq!(settings.theme_mode, mode);
        }
    }
}
