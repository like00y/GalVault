//! `galvault-core` 统一错误体系。

use std::fmt;
use std::path::PathBuf;

/// 核心模块统一结果类型。
pub type CoreResult<T> = Result<T, CoreError>;

/// `galvault-core` 错误枚举，覆盖安全路径校验、保险库布局、序列化与沙盒引擎异常。
#[derive(Debug)]
pub enum CoreError {
    /// 非法游戏 ID（为空、超长或包含非法字符）。
    InvalidGameId { id: String, reason: &'static str },
    /// 不安全的相对路径（为空、绝对路径、含盘符前缀、`..` 穿越或控制字符）。
    UnsafeRelativePath { path: String, reason: &'static str },
    /// 命中 Windows 保留设备名（如 `CON`、`NUL`、`COM1`、`LPT1` 等）。
    ReservedDeviceName { path: String, component: String },
    /// 包含 Windows NTFS 备用数据流标识符（`:`）。
    AlternateDataStream { path: String, component: String },
    /// 候选路径越出允许的父目录边界（含前缀欺骗与符号链接逃逸拦截）。
    PathOutOfBounds { root: PathBuf, candidate: PathBuf },
    /// 在受控目录或路径链路中检测到禁止的重解析点（符号链接、目录联接 Junction 等）。
    ReparsePointDetected { path: PathBuf },
    /// 读取受控文件时体积超过安全字节上限（防御恶意构造大文件引发宿主机 OOM）。
    FileTooLarge { path: PathBuf, limit_bytes: u64 },
    /// 违反安全基线的沙盒挂载请求（如挂载 `C:\Users`、整个 `Games`/`Profiles` 根或非只读 `RuntimePack`）。
    ForbiddenMount {
        host_folder: PathBuf,
        sandbox_folder: String,
        reason: &'static str,
    },
    /// 字段或参数不合法。
    InvalidArgument { field: &'static str, reason: String },
    /// 文件系统 I/O 失败。
    Io {
        context: String,
        source: std::io::Error,
    },
    /// JSON 等协议数据序列化或反序列化失败。
    Serialization {
        context: &'static str,
        source: serde_json::Error,
    },
    /// 底层沙盒引擎（如 `wsb.exe`）执行失败。
    SandboxProvider {
        operation: &'static str,
        exit_code: Option<i32>,
        message: String,
    },
    /// 启动命令已发出，尚无法确认是否遗留实例。
    SandboxStartUnconfirmed {
        existing_ids: Vec<String>,
        /// 启动失败后首次有效列表中的新增实例。查询失败时留待复核。
        candidate_ids: Option<Vec<String>>,
        message: String,
    },
}

impl CoreError {
    /// 构造带中文上下文的文件系统 I/O 错误。
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// 构造带上下文的 JSON 序列化/反序列化错误。
    pub fn serialization(context: &'static str, source: serde_json::Error) -> Self {
        Self::Serialization { context, source }
    }

    /// 判断是否为 `wsb exec -r ExistingLogin` 会话尚未登录就绪（`0x80070520` / `-2147023584`）。
    pub fn is_session_not_ready(&self) -> bool {
        matches!(
            self,
            Self::SandboxProvider {
                exit_code: Some(crate::provider::WSB_ERR_NO_SUCH_LOGON_SESSION),
                ..
            }
        )
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGameId { id, reason } => {
                write!(f, "非法的游戏 ID {:?}：{}", id, reason)
            }
            Self::UnsafeRelativePath { path, reason } => {
                write!(f, "不安全的相对路径 {:?}：{}", path, reason)
            }
            Self::ReservedDeviceName { path, component } => {
                write!(
                    f,
                    "路径 {:?} 包含 Windows 保留设备名组件 {:?}",
                    path, component
                )
            }
            Self::AlternateDataStream { path, component } => {
                write!(
                    f,
                    "路径 {:?} 包含非法的 NTFS 备用数据流组件 {:?}",
                    path, component
                )
            }
            Self::PathOutOfBounds { root, candidate } => {
                write!(
                    f,
                    "路径越界：候选路径 {:?} 不在安全根目录 {:?} 边界内",
                    candidate, root
                )
            }
            Self::ReparsePointDetected { path } => {
                write!(f, "检测到禁止的重解析点（符号链接/目录联接）：{:?}", path)
            }
            Self::FileTooLarge { path, limit_bytes } => {
                write!(
                    f,
                    "文件 {:?} 体积超过安全读取上限（{} 字节）",
                    path, limit_bytes
                )
            }
            Self::ForbiddenMount {
                host_folder,
                sandbox_folder,
                reason,
            } => {
                write!(
                    f,
                    "禁止的沙盒挂载 {:?} -> {:?}：{}",
                    host_folder, sandbox_folder, reason
                )
            }
            Self::InvalidArgument { field, reason } => {
                write!(f, "无效参数 [{}]：{}", field, reason)
            }
            Self::Io { context, source } => {
                write!(f, "I/O 操作失败（{}）：{}", context, source)
            }
            Self::Serialization { context, source } => {
                write!(f, "协议序列化失败（{}）：{}", context, source)
            }
            Self::SandboxStartUnconfirmed { message, .. } => {
                write!(f, "沙盒启动结果未确认：{message}")
            }
            Self::SandboxProvider {
                operation,
                exit_code: Some(code),
                message,
            } => {
                write!(
                    f,
                    "沙盒引擎操作 [{}] 失败（退出码 {}）：{}",
                    operation, code, message
                )
            }
            Self::SandboxProvider {
                operation,
                exit_code: None,
                message,
            } => {
                write!(f, "沙盒引擎操作 [{}] 失败：{}", operation, message)
            }
        }
    }
}

impl std::error::Error for CoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Serialization { source, .. } => Some(source),
            _ => None,
        }
    }
}
