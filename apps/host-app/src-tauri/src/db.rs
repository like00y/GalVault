//! SQLite WAL 模式持久化层（`<Vault>\galvault.db`）。
//!
//! 一次性建齐 `games`、`play_sessions`、`snapshots`、`security_alerts` 四大核心业务表
//! 与馆藏序列元数据表 `vault_meta`，完整支撑 MVP 及后续快照时光机与安全哨兵扩展。

use std::path::Path;
use std::time::Duration;

use galvault_core::{
    GameProfile, GameStorageMode, RtpKind, RunDiagnosticsSummary, SandboxPolicy, SecurityAlert,
    SecurityStatus, SnapshotKind, SnapshotMeta, SuspiciousFileEntry, VaultLayout, validate_game_id,
    validate_game_notes,
};
use rusqlite::{
    Connection, ErrorCode, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const META_KEY_LAST_SERIAL_SEQ: &str = "last_serial_seq";
const GAME_METADATA_COLUMNS: [(&str, &str); 4] = [
    ("play_status", "TEXT NOT NULL DEFAULT 'unplayed'"),
    ("notes", "TEXT"),
    ("detected_engine", "TEXT"),
    ("last_diagnostics_json", "TEXT"),
];

/// 单次沙盒游玩会话记录模型（映射 `play_sessions` 表）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaySessionRecord {
    pub session_id: String,
    pub game_id: String,
    pub sandbox_id: String,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub duration_seconds: u64,
    pub exit_status: String,
    pub exit_code: Option<i32>,
}

/// 宿主机 SQLite 保险库数据库访问句柄。
pub struct VaultDb {
    conn: Connection,
}

impl VaultDb {
    /// 在指定数据库文件路径打开并初始化 WAL 模式 SQLite 数据库（要求父目录已存在）。
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self, String> {
        let path = db_path.as_ref();
        let conn = Connection::open(path)
            .map_err(|e| format!("打开 SQLite 数据库 {:?} 失败：{e}", path))?;

        conn.busy_timeout(Duration::from_millis(5000))
            .map_err(|e| format!("设置 SQLite busy_timeout 失败：{e}"))?;

        Self::enable_wal(&conn)?;
        conn.execute_batch("PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;")
            .map_err(|e| format!("设置 SQLite 同步模式与外键约束失败：{e}"))?;

        let mut db = Self { conn };
        db.init_schema()?;
        Ok(db)
    }

    fn enable_wal(conn: &Connection) -> Result<(), String> {
        const MAX_RETRIES: usize = 25;
        let mut retries = 0;
        loop {
            match conn.query_row("PRAGMA journal_mode = WAL;", [], |row| {
                row.get::<_, String>(0)
            }) {
                Ok(mode) if mode.eq_ignore_ascii_case("wal") => return Ok(()),
                Ok(mode) => return Err(format!("启用 SQLite WAL 失败，当前日志模式为 {mode}")),
                Err(err)
                    if retries < MAX_RETRIES
                        && matches!(
                            err.sqlite_error_code(),
                            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
                        ) =>
                {
                    // 并发打开旧库时，切换日志模式可能直接返回锁冲突。
                    retries += 1;
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(err) => return Err(format!("启用 SQLite WAL 失败：{err}")),
            }
        }
    }

    /// 确保 `VaultLayout` 顶层目录存在后打开并初始化 `<Vault>\galvault.db`。
    pub fn open_in_vault(vault: &VaultLayout) -> Result<Self, String> {
        Self::check_vault_db_paths(vault)?;
        vault.ensure_vault_dirs().map_err(|e| e.to_string())?;
        Self::open(vault.db_path())
    }

    /// 若 `<Vault>\galvault.db` 已存在则只读感知式打开，若不存在则返回 `Ok(None)`（严守懒初始化红线）。
    pub fn open_if_exists(vault: &VaultLayout) -> Result<Option<Self>, String> {
        Self::check_vault_db_paths(vault)?;
        let db_path = vault.db_path();
        if !db_path
            .try_exists()
            .map_err(|e| format!("检查数据库路径失败：{e}"))?
        {
            return Ok(None);
        }
        Self::open(db_path).map(Some)
    }

    /// 查询已准备好的库，避免预检和运行中相册读取触发 WAL 设置或迁移。
    pub(crate) fn open_read_only(vault: &VaultLayout) -> Result<Option<Self>, String> {
        Self::check_vault_db_paths(vault)?;
        let path = vault.db_path();
        if !path.try_exists().map_err(|e| e.to_string())? {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("只读打开 SQLite 数据库失败：{e}"))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| e.to_string())?;
        Ok(Some(Self { conn }))
    }

    fn check_vault_db_paths(vault: &VaultLayout) -> Result<(), String> {
        for name in [
            "galvault.db",
            "galvault.db-wal",
            "galvault.db-shm",
            "galvault.db-journal",
        ] {
            galvault_core::ensure_no_reparse_points_in_path(&vault.root().join(name))
                .map_err(|e| format!("数据库路径不安全：{e}"))?;
        }
        Ok(())
    }

    pub(crate) fn list_cover_paths(&self) -> Result<Vec<(String, String)>, String> {
        let result = (|| {
            let mut stmt = self.conn.prepare(
                "SELECT game_id, cover_image_path FROM games WHERE cover_image_path IS NOT NULL",
            )?;
            stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })();
        result.map_err(|e| format!("读取游戏封面记录失败：{e}"))
    }

    pub(crate) fn update_cover_path(&mut self, game_id: &str, path: &str) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE games SET cover_image_path = ?1 WHERE game_id = ?2",
                params![path, game_id],
            )
            .map_err(|e| format!("更新游戏封面路径失败：{e}"))?;
        Ok(())
    }

    pub(crate) fn is_cover_referenced(&self, path: &str) -> Result<bool, String> {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM games WHERE cover_image_path = ?1 COLLATE NOCASE)",
                [path],
                |row| row.get(0),
            )
            .map_err(|e| format!("查询封面引用失败：{e}"))
    }

    /// 初始化全部表结构与索引。
    fn init_schema(&mut self) -> Result<(), String> {
        self.conn
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS vault_meta (
                    key   TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS games (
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
                    security_status_json TEXT NOT NULL,
                    play_status          TEXT NOT NULL DEFAULT 'unplayed',
                    notes                TEXT,
                    detected_engine      TEXT,
                    last_diagnostics_json TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_games_sort
                    ON games(last_played_at DESC, created_at DESC);

                CREATE TABLE IF NOT EXISTS play_sessions (
                    session_id       TEXT PRIMARY KEY,
                    game_id          TEXT NOT NULL,
                    sandbox_id       TEXT NOT NULL,
                    started_at       TEXT NOT NULL,
                    ended_at         TEXT,
                    duration_seconds INTEGER NOT NULL DEFAULT 0,
                    exit_status      TEXT NOT NULL,
                    exit_code        INTEGER,
                    FOREIGN KEY (game_id) REFERENCES games(game_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_play_sessions_game_id
                    ON play_sessions(game_id, started_at DESC);

                CREATE TABLE IF NOT EXISTS snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    game_id     TEXT NOT NULL,
                    kind        TEXT NOT NULL,
                    note        TEXT,
                    file_name   TEXT NOT NULL,
                    size_bytes  INTEGER NOT NULL DEFAULT 0,
                    created_at  TEXT NOT NULL,
                    sha256      TEXT NOT NULL DEFAULT '',
                    FOREIGN KEY (game_id) REFERENCES games(game_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_snapshots_game_id
                    ON snapshots(game_id, created_at DESC);

                CREATE TABLE IF NOT EXISTS security_alerts (
                    alert_id     TEXT PRIMARY KEY,
                    game_id      TEXT NOT NULL,
                    created_at   TEXT NOT NULL,
                    resolved     INTEGER NOT NULL DEFAULT 0,
                    entries_json TEXT NOT NULL,
                    FOREIGN KEY (game_id) REFERENCES games(game_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_security_alerts_game_resolved
                    ON security_alerts(game_id, resolved, created_at DESC);",
            )
            .map_err(|e| format!("初始化 SQLite 表结构失败：{e}"))?;

        self.ensure_games_metadata_columns()?;
        self.ensure_snapshots_sha256_column()
    }

    fn ensure_games_metadata_columns(&mut self) -> Result<(), String> {
        if Self::missing_games_metadata_columns(&self.conn)?.is_empty() {
            return Ok(());
        }

        // 在获取写锁后重新检查，允许两个连接同时打开旧库。
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("开启游戏档案列迁移事务失败：{e}"))?;
        for (name, definition) in Self::missing_games_metadata_columns(&tx)? {
            tx.execute(
                &format!("ALTER TABLE games ADD COLUMN {name} {definition}"),
                [],
            )
            .map_err(|e| format!("迁移 games.{name} 列失败：{e}"))?;
        }
        tx.commit()
            .map_err(|e| format!("提交游戏档案列迁移事务失败：{e}"))
    }

    fn missing_games_metadata_columns(
        conn: &Connection,
    ) -> Result<Vec<(&'static str, &'static str)>, String> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(games)")
            .map_err(|e| format!("检查 games 表列结构失败：{e}"))?;
        let names = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .and_then(|rows| rows.collect::<rusqlite::Result<Vec<_>>>())
            .map_err(|e| format!("读取 games 表列名失败：{e}"))?;
        Ok(GAME_METADATA_COLUMNS
            .into_iter()
            .filter(|(name, _)| !names.iter().any(|column| column.eq_ignore_ascii_case(name)))
            .collect())
    }

    /// 幂等检查历史数据库 `snapshots` 表是否存在 `sha256` 列，若缺失则在 `BEGIN IMMEDIATE` 事务内二次检查并平滑迁移（防首屏并发打开竞态）。
    fn ensure_snapshots_sha256_column(&mut self) -> Result<(), String> {
        if Self::snapshots_has_sha256_column(&self.conn)? {
            return Ok(());
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("开启 snapshots.sha256 迁移事务失败：{e}"))?;

        if Self::snapshots_has_sha256_column(&tx)? {
            tx.commit()
                .map_err(|e| format!("提交 snapshots.sha256 迁移检查事务失败：{e}"))?;
            return Ok(());
        }

        match tx.execute(
            "ALTER TABLE snapshots ADD COLUMN sha256 TEXT NOT NULL DEFAULT '';",
            [],
        ) {
            Ok(_) => tx
                .commit()
                .map_err(|e| format!("提交 snapshots.sha256 平滑迁移事务失败：{e}")),
            Err(err) => {
                let err_lower = err.to_string().to_ascii_lowercase();
                if err_lower.contains("duplicate column name")
                    && Self::snapshots_has_sha256_column(&tx)?
                {
                    tx.commit()
                        .map_err(|e| format!("提交 snapshots.sha256 幂等迁移事务失败：{e}"))?;
                    return Ok(());
                }
                Err(format!("平滑迁移 snapshots.sha256 列失败：{err}"))
            }
        }
    }

    fn snapshots_has_sha256_column(conn: &Connection) -> Result<bool, String> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(snapshots);")
            .map_err(|e| format!("检查 snapshots 表列结构失败：{e}"))?;
        let col_names = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| format!("读取 snapshots 表列结构失败：{e}"))?;

        for col_res in col_names {
            let name = col_res.map_err(|e| format!("解析 snapshots 列名失败：{e}"))?;
            if name.eq_ignore_ascii_case("sha256") {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// 查询当前 SQLite 连接的 `journal_mode`（供单元测试验证 WAL 模式已生效）。
    pub fn journal_mode(&self) -> Result<String, String> {
        self.conn
            .query_row("PRAGMA journal_mode;", [], |row| row.get::<_, String>(0))
            .map(|m| m.to_ascii_lowercase())
            .map_err(|e| format!("读取 SQLite journal_mode 失败：{e}"))
    }

    /// 在单个事务中自动分配递增馆藏编号（`GV-001`, `GV-002`...）并插入新游戏档案。
    pub fn insert_game_with_next_serial(
        &mut self,
        mut profile: GameProfile,
    ) -> Result<GameProfile, String> {
        profile.validate().map_err(|e| e.to_string())?;

        let tx = self
            .conn
            .transaction()
            .map_err(|e| format!("开启入库事务失败：{e}"))?;

        let next_serial = Self::allocate_serial_in_tx(&tx)?;
        profile.serial_code = next_serial;
        profile.security_status = profile.compute_security_status(0);

        Self::insert_game_row(&tx, &profile)?;

        tx.commit().map_err(|e| format!("提交入库事务失败：{e}"))?;
        Ok(profile)
    }

    /// 按已有 `serial_code` 直接插入游戏档案（校验字段与唯一性）。
    pub fn insert_game(&mut self, profile: &GameProfile) -> Result<(), String> {
        profile.validate().map_err(|e| e.to_string())?;
        if profile.serial_code.trim().is_empty() {
            return Err("馆藏编号 serial_code 不能为空".to_string());
        }
        let tx = self
            .conn
            .transaction()
            .map_err(|e| format!("开启插入游戏事务失败：{e}"))?;
        Self::insert_game_row(&tx, profile)?;
        tx.commit()
            .map_err(|e| format!("提交插入游戏事务失败：{e}"))
    }

    /// 查询指定 `game_id` 的完整档案（实时合并未解决安全告警计数计算 `security_status`）。
    pub fn get_game(&self, game_id: &str) -> Result<Option<GameProfile>, String> {
        Self::get_game_on(&self.conn, game_id)
    }

    fn get_game_on(conn: &Connection, game_id: &str) -> Result<Option<GameProfile>, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;

        let mut stmt = conn
            .prepare(
                "SELECT
                    game_id, serial_code, title, storage_mode_json, exe_relative_path,
                    cover_image_path, icon_png_base64, theme_color_hex, tags_json,
                    is_favorite, policy_json, detected_rtp_json, total_play_seconds,
                    last_played_at, created_at, security_status_json, play_status, notes, detected_engine
                 FROM games
                 WHERE game_id = ?1",
            )
            .map_err(|e| format!("准备查询单游戏 SQL 失败：{e}"))?;

        let maybe_profile = stmt
            .query_row(params![game_id], Self::map_game_row)
            .optional()
            .map_err(|e| format!("查询游戏 [{game_id}] 失败：{e}"))?;

        let Some(raw_res) = maybe_profile else {
            return Ok(None);
        };
        let mut profile = raw_res?;
        let unresolved_count = Self::count_unresolved_suspicious_files_on(conn, &profile.game_id)?;
        profile.security_status = profile.compute_security_status(unresolved_count);
        Ok(Some(profile))
    }

    /// 列出全部游戏档案，严格按 `last_played_at DESC NULLS LAST, created_at DESC` 排序。
    pub fn list_games(&self) -> Result<Vec<GameProfile>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT
                    game_id, serial_code, title, storage_mode_json, exe_relative_path,
                    cover_image_path, icon_png_base64, theme_color_hex, tags_json,
                    is_favorite, policy_json, detected_rtp_json, total_play_seconds,
                    last_played_at, created_at, security_status_json, play_status, notes, detected_engine
                 FROM games
                 ORDER BY last_played_at DESC NULLS LAST, created_at DESC, serial_code DESC",
            )
            .map_err(|e| format!("准备游戏列表查询 SQL 失败：{e}"))?;

        let rows = stmt
            .query_map([], Self::map_game_row)
            .map_err(|e| format!("执行游戏列表查询失败：{e}"))?;

        let mut list = Vec::new();
        for row_res in rows {
            let mut profile = row_res.map_err(|e| format!("读取游戏行数据失败：{e}"))??;
            let unresolved_count = self.count_unresolved_suspicious_files(&profile.game_id)?;
            profile.security_status = profile.compute_security_status(unresolved_count);
            list.push(profile);
        }
        Ok(list)
    }

    /// 更新已存在的游戏档案，同步重算 `security_status` 并返回最新模型。
    pub fn update_game(&mut self, profile: &GameProfile) -> Result<GameProfile, String> {
        profile.validate().map_err(|e| e.to_string())?;

        let mut updated = profile.clone();

        let storage_mode_json = serde_json::to_string(&updated.storage_mode)
            .map_err(|e| format!("序列化 storage_mode 失败：{e}"))?;
        let tags_json =
            serde_json::to_string(&updated.tags).map_err(|e| format!("序列化 tags 失败：{e}"))?;
        let policy_json = serde_json::to_string(&updated.policy)
            .map_err(|e| format!("序列化 policy 失败：{e}"))?;
        let detected_rtp_json = updated
            .detected_rtp
            .map(|r| serde_json::to_string(&r))
            .transpose()
            .map_err(|e| format!("序列化 detected_rtp 失败：{e}"))?;
        let play_status = enum_text(updated.play_status)?;
        let detected_engine = updated.detected_engine.map(enum_text).transpose()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("开启游戏档案更新事务失败：{e}"))?;
        let unresolved_count = Self::count_unresolved_suspicious_files_on(&tx, &updated.game_id)?;
        updated.security_status = updated.compute_security_status(unresolved_count);
        let security_status_json = serde_json::to_string(&updated.security_status)
            .map_err(|e| format!("序列化 security_status 失败：{e}"))?;

        let affected = tx
            .execute(
                "UPDATE games SET
                    title = ?2,
                    storage_mode_json = ?3,
                    exe_relative_path = ?4,
                    cover_image_path = ?5,
                    icon_png_base64 = ?6,
                    theme_color_hex = ?7,
                    tags_json = ?8,
                    is_favorite = ?9,
                    policy_json = ?10,
                    detected_rtp_json = ?11,
                    total_play_seconds = ?12,
                    last_played_at = ?13,
                    security_status_json = ?14,
                    play_status = ?15,
                    notes = ?16,
                    detected_engine = ?17
                 WHERE game_id = ?1",
                params![
                    updated.game_id,
                    updated.title,
                    storage_mode_json,
                    updated.exe_relative_path,
                    updated.cover_image_path,
                    updated.icon_png_base64,
                    updated.theme_color_hex,
                    tags_json,
                    i32::from(updated.is_favorite),
                    policy_json,
                    detected_rtp_json,
                    updated.total_play_seconds as i64,
                    updated.last_played_at,
                    security_status_json,
                    play_status,
                    updated.notes,
                    detected_engine,
                ],
            )
            .map_err(|e| format!("更新游戏 [{0}] 失败：{e}", updated.game_id))?;

        if affected == 0 {
            return Err(format!("未找到指定的游戏档案：{}", updated.game_id));
        }

        tx.commit()
            .map_err(|e| format!("提交游戏档案更新事务失败：{e}"))?;
        Ok(updated)
    }

    /// 独立写入最近一次收到的运行诊断，避免常规档案更新覆盖诊断。
    pub fn save_last_run_diagnostics(
        &mut self,
        game_id: &str,
        summary: &RunDiagnosticsSummary,
    ) -> Result<(), String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let json =
            serde_json::to_string(summary).map_err(|e| format!("序列化运行诊断失败：{e}"))?;
        let affected = self
            .conn
            .execute(
                "UPDATE games SET last_diagnostics_json = ?2 WHERE game_id = ?1",
                params![game_id, json],
            )
            .map_err(|e| format!("保存游戏 [{game_id}] 的运行诊断失败：{e}"))?;
        if affected == 0 {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        }
        Ok(())
    }

    pub fn get_last_run_diagnostics(
        &self,
        game_id: &str,
    ) -> Result<Option<RunDiagnosticsSummary>, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT last_diagnostics_json FROM games WHERE game_id = ?1",
                [game_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("读取游戏 [{game_id}] 的运行诊断失败：{e}"))?
            .flatten();
        json.map(|raw| {
            serde_json::from_str(&raw)
                .map_err(|e| format!("解析游戏 [{game_id}] 的 last_diagnostics_json 失败：{e}"))
        })
        .transpose()
    }

    /// 删除指定游戏档案（外键 `ON DELETE CASCADE` 自动级联删除关联会话、快照与告警）。
    pub fn delete_game(&mut self, game_id: &str) -> Result<bool, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let affected = self
            .conn
            .execute("DELETE FROM games WHERE game_id = ?1", params![game_id])
            .map_err(|e| format!("删除游戏 [{game_id}] 记录失败：{e}"))?;
        Ok(affected > 0)
    }

    /// 插入新的游玩会话启动记录。
    pub fn insert_play_session(&mut self, record: &PlaySessionRecord) -> Result<(), String> {
        validate_game_id(&record.game_id).map_err(|e| e.to_string())?;
        self.conn
            .execute(
                "INSERT INTO play_sessions (
                    session_id, game_id, sandbox_id, started_at,
                    ended_at, duration_seconds, exit_status, exit_code
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    record.session_id,
                    record.game_id,
                    record.sandbox_id,
                    record.started_at,
                    record.ended_at,
                    record.duration_seconds as i64,
                    record.exit_status,
                    record.exit_code,
                ],
            )
            .map_err(|e| format!("记录游玩会话 [{}] 失败：{e}", record.session_id))?;
        Ok(())
    }

    /// 宿主启动时结束上一进程遗留的会话，保留已记录的时长与游戏累计统计。
    pub fn interrupt_running_sessions(&mut self, ended_at: &str) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE play_sessions
                 SET exit_status = 'interrupted', ended_at = COALESCE(ended_at, MAX(started_at, ?1))
                 WHERE exit_status = 'running'",
                params![ended_at],
            )
            .map_err(|e| format!("收敛历史运行中会话失败：{e}"))?;
        Ok(())
    }

    /// 仅首次完结运行中的会话时结算，重试回收不能再次累计时长。
    pub fn finish_play_session(
        &mut self,
        session_id: &str,
        ended_at: &str,
        played_seconds: Option<u64>,
        exit_status: &str,
        exit_code: Option<i32>,
    ) -> Result<Option<GameProfile>, String> {
        let tx = self
            .conn
            .transaction()
            .map_err(|e| format!("开启会话收尾事务失败：{e}"))?;

        let game_id: Option<String> = tx
            .query_row(
                "SELECT game_id FROM play_sessions
                 WHERE session_id = ?1 AND exit_status = 'running' AND ended_at IS NULL",
                params![session_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("查询会话 [{session_id}] 所属游戏失败：{e}"))?;

        let Some(gid) = game_id else {
            return Ok(None);
        };

        tx.execute(
            "UPDATE play_sessions
             SET ended_at = ?2,
                 duration_seconds = ?3,
                 exit_status = ?4,
                 exit_code = ?5
             WHERE session_id = ?1",
            params![
                session_id,
                ended_at,
                played_seconds.unwrap_or_default() as i64,
                exit_status,
                exit_code,
            ],
        )
        .map_err(|e| format!("更新会话 [{session_id}] 结束状态失败：{e}"))?;

        if let Some(seconds) = played_seconds {
            tx.execute(
                "UPDATE games
                 SET total_play_seconds = total_play_seconds + ?2,
                     last_played_at = ?3
                 WHERE game_id = ?1",
                params![gid, seconds as i64, ended_at],
            )
            .map_err(|e| format!("累加游戏 [{gid}] 游玩时长失败：{e}"))?;
        }

        tx.commit()
            .map_err(|e| format!("提交会话收尾事务失败：{e}"))?;

        self.get_game(&gid)
    }

    /// 仅更正已结算会话的回收结果，保留首次结束时间、退出码和游玩统计。
    pub(crate) fn record_stop_recovery(
        &self,
        session_id: &str,
        scan_ok: bool,
    ) -> Result<(), String> {
        let status = if scan_ok {
            "stopRecovered"
        } else {
            "stopRecoveredScanFailed"
        };
        self.conn
            .execute(
                "UPDATE play_sessions SET exit_status = ?2
             WHERE session_id = ?1 AND exit_status = 'stopUnconfirmed'",
                params![session_id, status],
            )
            .map_err(|e| format!("记录会话 [{session_id}] 回收结果失败：{e}"))?;
        Ok(())
    }

    /// 列出指定游戏的历史游玩会话记录（按 `started_at DESC` 排序）。
    pub fn list_play_sessions(&self, game_id: &str) -> Result<Vec<PlaySessionRecord>, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT session_id, game_id, sandbox_id, started_at,
                        ended_at, duration_seconds, exit_status, exit_code
                 FROM play_sessions
                 WHERE game_id = ?1
                 ORDER BY started_at DESC, rowid DESC",
            )
            .map_err(|e| format!("准备查询游玩会话 SQL 失败：{e}"))?;

        let rows = stmt
            .query_map(params![game_id], |row| {
                let dur: i64 = row.get(5)?;
                Ok(PlaySessionRecord {
                    session_id: row.get(0)?,
                    game_id: row.get(1)?,
                    sandbox_id: row.get(2)?,
                    started_at: row.get(3)?,
                    ended_at: row.get(4)?,
                    duration_seconds: dur.max(0) as u64,
                    exit_status: row.get(6)?,
                    exit_code: row.get(7)?,
                })
            })
            .map_err(|e| format!("查询游玩会话列表失败：{e}"))?;

        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("读取游玩会话行失败：{e}"))?);
        }
        Ok(out)
    }

    /// 插入存档快照元数据（兼容不携带 SHA-256 摘要的历史/测试调用，默认落库空摘要）。
    pub fn insert_snapshot(&mut self, snap: &SnapshotMeta) -> Result<(), String> {
        self.insert_snapshot_with_sha256(snap, "")
    }

    /// 插入存档快照元数据并持久化 ZIP 精确 SHA-256 摘要（空字符串仅用于历史兼容，非空须为 64 位十六进制）。
    pub fn insert_snapshot_with_sha256(
        &mut self,
        snap: &SnapshotMeta,
        sha256: &str,
    ) -> Result<(), String> {
        validate_game_id(&snap.game_id).map_err(|e| e.to_string())?;
        let normalized_sha = sha256.trim().to_ascii_lowercase();
        if !normalized_sha.is_empty()
            && (normalized_sha.len() != 64
                || !normalized_sha.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(format!("快照 SHA-256 摘要格式非法：{:?}", sha256));
        }

        let kind_str = match snap.kind {
            SnapshotKind::Auto => "auto",
            SnapshotKind::Manual => "manual",
        };
        self.conn
            .execute(
                "INSERT INTO snapshots (
                    snapshot_id, game_id, kind, note, file_name, size_bytes, created_at, sha256
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    snap.snapshot_id,
                    snap.game_id,
                    kind_str,
                    snap.note,
                    snap.file_name,
                    snap.size_bytes as i64,
                    snap.created_at,
                    normalized_sha,
                ],
            )
            .map_err(|e| format!("写入快照元数据 [{}] 失败：{e}", snap.snapshot_id))?;
        Ok(())
    }

    /// 列出指定游戏的快照元数据列表（按 `created_at DESC` 排序）。
    pub fn list_snapshots(&self, game_id: &str) -> Result<Vec<SnapshotMeta>, String> {
        self.list_snapshots_with_sha256(game_id)
            .map(|items| items.into_iter().map(|(meta, _)| meta).collect())
    }

    /// 列出指定游戏的快照元数据与持久化 `sha256` 摘要（按 `created_at DESC` 排序）。
    pub fn list_snapshots_with_sha256(
        &self,
        game_id: &str,
    ) -> Result<Vec<(SnapshotMeta, String)>, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT snapshot_id, game_id, kind, note, file_name, size_bytes, created_at, sha256
                 FROM snapshots
                 WHERE game_id = ?1
                 ORDER BY created_at DESC, rowid DESC",
            )
            .map_err(|e| format!("准备快照列表查询 SQL 失败：{e}"))?;

        let rows = stmt
            .query_map(params![game_id], |row| {
                let kind_raw: String = row.get(2)?;
                let size_i64: i64 = row.get(5)?;
                let kind = match kind_raw.as_str() {
                    "manual" => SnapshotKind::Manual,
                    _ => SnapshotKind::Auto,
                };
                let sha256: String = row.get(7)?;
                Ok((
                    SnapshotMeta {
                        snapshot_id: row.get(0)?,
                        game_id: row.get(1)?,
                        kind,
                        note: row.get(3)?,
                        file_name: row.get(4)?,
                        size_bytes: size_i64.max(0) as u64,
                        created_at: row.get(6)?,
                    },
                    sha256,
                ))
            })
            .map_err(|e| format!("执行快照列表查询失败：{e}"))?;

        let mut list = Vec::new();
        for item in rows {
            list.push(item.map_err(|e| format!("读取快照行数据失败：{e}"))?);
        }
        Ok(list)
    }

    /// 按 `game_id` 与 `snapshot_id` 精确查询单份快照元数据（校验归属关系，防跨游戏越权操作）。
    pub fn get_snapshot(
        &self,
        game_id: &str,
        snapshot_id: &str,
    ) -> Result<Option<SnapshotMeta>, String> {
        self.get_snapshot_with_sha256(game_id, snapshot_id)
            .map(|opt| opt.map(|(meta, _)| meta))
    }

    /// 按 `game_id` 与 `snapshot_id` 精确查询单份快照元数据及其持久化 `sha256` 摘要。
    pub fn get_snapshot_with_sha256(
        &self,
        game_id: &str,
        snapshot_id: &str,
    ) -> Result<Option<(SnapshotMeta, String)>, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT snapshot_id, game_id, kind, note, file_name, size_bytes, created_at, sha256
                 FROM snapshots
                 WHERE game_id = ?1 AND snapshot_id = ?2",
            )
            .map_err(|e| format!("准备单快照查询 SQL 失败：{e}"))?;

        stmt.query_row(params![game_id, snapshot_id], |row| {
            let kind_raw: String = row.get(2)?;
            let size_i64: i64 = row.get(5)?;
            let kind = match kind_raw.as_str() {
                "manual" => SnapshotKind::Manual,
                _ => SnapshotKind::Auto,
            };
            let sha256: String = row.get(7)?;
            Ok((
                SnapshotMeta {
                    snapshot_id: row.get(0)?,
                    game_id: row.get(1)?,
                    kind,
                    note: row.get(3)?,
                    file_name: row.get(4)?,
                    size_bytes: size_i64.max(0) as u64,
                    created_at: row.get(6)?,
                },
                sha256,
            ))
        })
        .optional()
        .map_err(|e| format!("查询快照 [{snapshot_id}] 失败：{e}"))
    }

    /// 按时间从旧到新（`created_at ASC, rowid ASC`）列出指定游戏的全部自动快照（`SnapshotKind::Auto`），
    /// 供自动快照滚动保留上限（10 份）淘汰逻辑精准定位最旧条目。
    pub fn list_auto_snapshots_oldest_first(
        &self,
        game_id: &str,
    ) -> Result<Vec<SnapshotMeta>, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT snapshot_id, game_id, kind, note, file_name, size_bytes, created_at
                 FROM snapshots
                 WHERE game_id = ?1 AND kind = 'auto'
                 ORDER BY created_at ASC, rowid ASC",
            )
            .map_err(|e| format!("准备自动快照列表查询 SQL 失败：{e}"))?;

        let rows = stmt
            .query_map(params![game_id], |row| {
                let size_i64: i64 = row.get(5)?;
                Ok(SnapshotMeta {
                    snapshot_id: row.get(0)?,
                    game_id: row.get(1)?,
                    kind: SnapshotKind::Auto,
                    note: row.get(3)?,
                    file_name: row.get(4)?,
                    size_bytes: size_i64.max(0) as u64,
                    created_at: row.get(6)?,
                })
            })
            .map_err(|e| format!("查询自动快照列表失败：{e}"))?;

        let mut list = Vec::new();
        for item in rows {
            list.push(item.map_err(|e| format!("读取自动快照行数据失败：{e}"))?);
        }
        Ok(list)
    }

    /// 删除指定 `snapshot_id` 的快照元数据记录。
    pub fn delete_snapshot(&mut self, snapshot_id: &str) -> Result<bool, String> {
        let affected = self
            .conn
            .execute(
                "DELETE FROM snapshots WHERE snapshot_id = ?1",
                params![snapshot_id],
            )
            .map_err(|e| format!("删除快照记录 [{snapshot_id}] 失败：{e}"))?;
        Ok(affected > 0)
    }

    /// 插入异常文件安全哨兵告警记录（供第三关安全哨兵直接复用），并同步刷新游戏状态列。
    pub fn insert_security_alert(&mut self, alert: &SecurityAlert) -> Result<(), String> {
        validate_game_id(&alert.game_id).map_err(|e| e.to_string())?;
        let entries_json = serde_json::to_string(&alert.entries)
            .map_err(|e| format!("序列化告警文件明细失败：{e}"))?;

        let tx = self.begin_alert_transaction()?;
        tx.execute(
            "INSERT INTO security_alerts (
                    alert_id, game_id, created_at, resolved, entries_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                alert.alert_id,
                alert.game_id,
                alert.created_at,
                i32::from(alert.resolved),
                entries_json,
            ],
        )
        .map_err(|e| format!("写入安全告警 [{}] 失败：{e}", alert.alert_id))?;

        Self::refresh_persisted_security_status(&tx, &alert.game_id)?;
        Self::commit_alert_transaction(tx)
    }

    /// 将指定安全告警标记为已解决，并同步重算所属游戏的 `security_status`。
    pub fn resolve_security_alert(&mut self, alert_id: &str) -> Result<bool, String> {
        let tx = self.begin_alert_transaction()?;
        let game_id: Option<String> = tx
            .query_row(
                "SELECT game_id FROM security_alerts WHERE alert_id = ?1",
                params![alert_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("查询安全告警 [{alert_id}] 失败：{e}"))?;

        let Some(gid) = game_id else {
            return Ok(false);
        };

        tx.execute(
            "UPDATE security_alerts SET resolved = 1 WHERE alert_id = ?1",
            params![alert_id],
        )
        .map_err(|e| format!("更新安全告警 [{alert_id}] 状态失败：{e}"))?;

        Self::refresh_persisted_security_status(&tx, &gid)?;
        Self::commit_alert_transaction(tx)?;
        Ok(true)
    }

    /// 插入或原地刷新指定游戏的未解决安全哨兵告警（避免同一批残留可疑文件重复堆叠脏记录），
    /// 并同步将所属游戏的 `security_status` 更新为 `SecurityStatus::SuspiciousAlert { count }`。
    pub fn upsert_unresolved_security_alert(
        &mut self,
        game_id: &str,
        entries: Vec<SuspiciousFileEntry>,
        created_at: &str,
    ) -> Result<SecurityAlert, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        if entries.is_empty() {
            return Err("安全告警的可疑文件明细列表不能为空".to_string());
        }

        let entries_json =
            serde_json::to_string(&entries).map_err(|e| format!("序列化告警文件明细失败：{e}"))?;

        let tx = self.begin_alert_transaction()?;
        let existing_ids: Vec<String> = {
            let mut stmt = tx
                .prepare(
                    "SELECT alert_id
                     FROM security_alerts
                     WHERE game_id = ?1 AND resolved = 0
                     ORDER BY created_at DESC, rowid DESC",
                )
                .map_err(|e| format!("查询游戏 [{game_id}] 现有未解决告警失败：{e}"))?;
            let rows = stmt
                .query_map(params![game_id], |row| row.get::<_, String>(0))
                .map_err(|e| format!("读取未解决告警 ID 列表失败：{e}"))?;
            let mut ids = Vec::new();
            for item in rows {
                ids.push(item.map_err(|e| format!("解析未解决告警 ID 失败：{e}"))?);
            }
            ids
        };

        let alert_id = if let Some((primary_id, extra_ids)) = existing_ids.split_first() {
            tx.execute(
                "UPDATE security_alerts
                     SET created_at = ?2,
                         entries_json = ?3,
                         resolved = 0
                     WHERE alert_id = ?1",
                params![primary_id, created_at, entries_json],
            )
            .map_err(|e| format!("刷新未解决安全告警 [{primary_id}] 失败：{e}"))?;

            for dup_id in extra_ids {
                tx.execute(
                    "UPDATE security_alerts SET resolved = 1 WHERE alert_id = ?1",
                    params![dup_id],
                )
                .map_err(|e| format!("归并重复未解决告警 [{dup_id}] 失败：{e}"))?;
            }
            primary_id.clone()
        } else {
            let new_id = format!("alert_{}", &Uuid::new_v4().simple().to_string()[..16]);
            tx.execute(
                "INSERT INTO security_alerts (
                        alert_id, game_id, created_at, resolved, entries_json
                     ) VALUES (?1, ?2, ?3, 0, ?4)",
                params![new_id, game_id, created_at, entries_json],
            )
            .map_err(|e| format!("写入安全告警 [{new_id}] 失败：{e}"))?;
            new_id
        };

        Self::refresh_persisted_security_status(&tx, game_id)?;
        Self::commit_alert_transaction(tx)?;

        Ok(SecurityAlert {
            alert_id,
            game_id: game_id.to_string(),
            created_at: created_at.to_string(),
            resolved: false,
            entries,
        })
    }

    /// 将指定游戏的全部未解决安全告警统一标记为 `resolved = true`，同步重算并持久化 `GameProfile.security_status`，
    /// 返回本次标记解决的告警记录条数。
    pub fn resolve_all_game_alerts(&mut self, game_id: &str) -> Result<usize, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let tx = self.begin_alert_transaction()?;
        let affected = tx
            .execute(
                "UPDATE security_alerts
                 SET resolved = 1
                 WHERE game_id = ?1 AND resolved = 0",
                params![game_id],
            )
            .map_err(|e| format!("批量解决游戏 [{game_id}] 未处理安全告警失败：{e}"))?;

        Self::refresh_persisted_security_status(&tx, game_id)?;
        Self::commit_alert_transaction(tx)?;
        Ok(affected)
    }

    /// 列出安全告警记录（支持仅筛选未处理告警，按 `created_at DESC` 排序）。
    pub fn list_security_alerts(
        &self,
        only_unresolved: bool,
    ) -> Result<Vec<SecurityAlert>, String> {
        let sql = if only_unresolved {
            "SELECT alert_id, game_id, created_at, resolved, entries_json
             FROM security_alerts
             WHERE resolved = 0
             ORDER BY created_at DESC, rowid DESC"
        } else {
            "SELECT alert_id, game_id, created_at, resolved, entries_json
             FROM security_alerts
             ORDER BY created_at DESC, rowid DESC"
        };

        let mut stmt = self
            .conn
            .prepare(sql)
            .map_err(|e| format!("准备安全告警查询 SQL 失败：{e}"))?;

        let rows = stmt
            .query_map([], |row| {
                let alert_id: String = row.get(0)?;
                let game_id: String = row.get(1)?;
                let created_at: String = row.get(2)?;
                let resolved_int: i32 = row.get(3)?;
                let entries_json: String = row.get(4)?;
                Ok((
                    alert_id,
                    game_id,
                    created_at,
                    resolved_int != 0,
                    entries_json,
                ))
            })
            .map_err(|e| format!("执行安全告警查询失败：{e}"))?;

        let mut alerts = Vec::new();
        for row_res in rows {
            let (alert_id, game_id, created_at, resolved, entries_json) =
                row_res.map_err(|e| format!("读取安全告警行失败：{e}"))?;
            let entries: Vec<SuspiciousFileEntry> = serde_json::from_str(&entries_json)
                .map_err(|e| format!("解析安全告警 [{alert_id}] 明细 JSON 失败：{e}"))?;
            alerts.push(SecurityAlert {
                alert_id,
                game_id,
                created_at,
                resolved,
                entries,
            });
        }
        Ok(alerts)
    }

    /// 统计某游戏当前未解决告警中包含的可疑文件总条目数。
    pub fn count_unresolved_suspicious_files(&self, game_id: &str) -> Result<usize, String> {
        Self::count_unresolved_suspicious_files_on(&self.conn, game_id)
    }

    fn count_unresolved_suspicious_files_on(
        conn: &Connection,
        game_id: &str,
    ) -> Result<usize, String> {
        let mut stmt = conn
            .prepare(
                "SELECT entries_json
                 FROM security_alerts
                 WHERE game_id = ?1 AND resolved = 0",
            )
            .map_err(|e| format!("准备统计未解决告警 SQL 失败：{e}"))?;

        let rows = stmt
            .query_map(params![game_id], |row| row.get::<_, String>(0))
            .map_err(|e| format!("统计游戏 [{game_id}] 未解决告警失败：{e}"))?;

        let mut total = 0usize;
        for json_res in rows {
            let raw = json_res.map_err(|e| format!("读取未解决告警 JSON 失败：{e}"))?;
            let entries: Vec<SuspiciousFileEntry> =
                serde_json::from_str(&raw).map_err(|e| format!("解析告警条目 JSON 失败：{e}"))?;
            total += entries.len().max(1);
        }
        Ok(total)
    }

    fn begin_alert_transaction(&mut self) -> Result<Transaction<'_>, String> {
        self.conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("开启安全告警事务失败：{e}"))
    }

    fn commit_alert_transaction(tx: Transaction<'_>) -> Result<(), String> {
        tx.commit()
            .map_err(|e| format!("提交安全告警事务失败：{e}"))
    }

    fn refresh_persisted_security_status(
        tx: &Transaction<'_>,
        game_id: &str,
    ) -> Result<(), String> {
        if let Some(profile) = Self::get_game_on(tx, game_id)? {
            let status_json = serde_json::to_string(&profile.security_status)
                .map_err(|e| format!("序列化 security_status 失败：{e}"))?;
            tx.execute(
                "UPDATE games SET security_status_json = ?2 WHERE game_id = ?1",
                params![game_id, status_json],
            )
            .map_err(|e| format!("同步游戏 [{game_id}] 安全状态列失败：{e}"))?;
        }
        Ok(())
    }

    fn allocate_serial_in_tx(tx: &Transaction<'_>) -> Result<String, String> {
        let stored_seq: u64 = tx
            .query_row(
                "SELECT value FROM vault_meta WHERE key = ?1",
                params![META_KEY_LAST_SERIAL_SEQ],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| format!("查询馆藏序号元数据失败：{e}"))?
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);

        // 同时扫描现有 games 表中的最大 GV-xxx 数字兜底，防止手动导入记录导致撞号
        let mut max_existing = 0u64;
        {
            let mut stmt = tx
                .prepare("SELECT serial_code FROM games")
                .map_err(|e| format!("扫描现有馆藏编号失败：{e}"))?;
            let codes = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|e| format!("读取现有馆藏编号失败：{e}"))?;
            for c in codes {
                let code_str = c.map_err(|e| format!("解析馆藏编号行失败：{e}"))?;
                if let Some(num_part) = code_str.strip_prefix("GV-")
                    && let Ok(n) = num_part.parse::<u64>()
                {
                    max_existing = max_existing.max(n);
                }
            }
        }

        let next = stored_seq.max(max_existing) + 1;
        tx.execute(
            "INSERT INTO vault_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![META_KEY_LAST_SERIAL_SEQ, next.to_string()],
        )
        .map_err(|e| format!("更新馆藏序号元数据失败：{e}"))?;

        Ok(format!("GV-{next:03}"))
    }

    fn insert_game_row(tx: &Transaction<'_>, profile: &GameProfile) -> Result<(), String> {
        let storage_mode_json = serde_json::to_string(&profile.storage_mode)
            .map_err(|e| format!("序列化 storage_mode 失败：{e}"))?;
        let tags_json =
            serde_json::to_string(&profile.tags).map_err(|e| format!("序列化 tags 失败：{e}"))?;
        let policy_json = serde_json::to_string(&profile.policy)
            .map_err(|e| format!("序列化 policy 失败：{e}"))?;
        let detected_rtp_json = profile
            .detected_rtp
            .map(|r| serde_json::to_string(&r))
            .transpose()
            .map_err(|e| format!("序列化 detected_rtp 失败：{e}"))?;
        let security_status_json = serde_json::to_string(&profile.security_status)
            .map_err(|e| format!("序列化 security_status 失败：{e}"))?;
        let play_status = enum_text(profile.play_status)?;
        let detected_engine = profile.detected_engine.map(enum_text).transpose()?;

        tx.execute(
            "INSERT INTO games (
                game_id, serial_code, title, storage_mode_json, exe_relative_path,
                cover_image_path, icon_png_base64, theme_color_hex, tags_json,
                is_favorite, policy_json, detected_rtp_json, total_play_seconds,
                last_played_at, created_at, security_status_json, play_status, notes, detected_engine
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            params![
                profile.game_id,
                profile.serial_code,
                profile.title,
                storage_mode_json,
                profile.exe_relative_path,
                profile.cover_image_path,
                profile.icon_png_base64,
                profile.theme_color_hex,
                tags_json,
                i32::from(profile.is_favorite),
                policy_json,
                detected_rtp_json,
                profile.total_play_seconds as i64,
                profile.last_played_at,
                profile.created_at,
                security_status_json,
                play_status,
                profile.notes,
                detected_engine,
            ],
        )
        .map_err(|e| format!("写入游戏档案 [{}] 到数据库失败：{e}", profile.game_id))?;

        Ok(())
    }

    fn map_game_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<GameProfile, String>> {
        let game_id: String = row.get(0)?;
        let serial_code: String = row.get(1)?;
        let title: String = row.get(2)?;
        let storage_mode_json: String = row.get(3)?;
        let exe_relative_path: String = row.get(4)?;
        let cover_image_path: Option<String> = row.get(5)?;
        let icon_png_base64: Option<String> = row.get(6)?;
        let theme_color_hex: Option<String> = row.get(7)?;
        let tags_json: String = row.get(8)?;
        let is_favorite_int: i32 = row.get(9)?;
        let policy_json: String = row.get(10)?;
        let detected_rtp_json: Option<String> = row.get(11)?;
        let total_play_i64: i64 = row.get(12)?;
        let last_played_at: Option<String> = row.get(13)?;
        let created_at: String = row.get(14)?;
        let security_status_json: String = row.get(15)?;
        let play_status: String = row.get(16)?;
        let notes: Option<String> = row.get(17)?;
        let detected_engine: Option<String> = row.get(18)?;

        let parsed = (|| -> Result<GameProfile, String> {
            let storage_mode: GameStorageMode = serde_json::from_str(&storage_mode_json)
                .map_err(|e| format!("反序列化游戏 [{game_id}] storage_mode 失败：{e}"))?;
            let tags: Vec<String> = serde_json::from_str(&tags_json)
                .map_err(|e| format!("反序列化游戏 [{game_id}] tags 失败：{e}"))?;
            let policy: SandboxPolicy = serde_json::from_str(&policy_json)
                .map_err(|e| format!("反序列化游戏 [{game_id}] policy 失败：{e}"))?;
            policy
                .validate()
                .map_err(|e| format!("游戏 [{game_id}] 的 policy 无效：{e}"))?;
            if let Some(notes) = &notes {
                validate_game_notes(notes)
                    .map_err(|e| format!("游戏 [{game_id}] 的 notes 无效：{e}"))?;
            }
            let play_status = serde_json::from_value(serde_json::Value::String(play_status))
                .map_err(|e| format!("反序列化游戏 [{game_id}] play_status 失败：{e}"))?;
            let detected_engine = detected_engine
                .map(|name| serde_json::from_value(serde_json::Value::String(name)))
                .transpose()
                .map_err(|e| format!("反序列化游戏 [{game_id}] detected_engine 失败：{e}"))?;
            let detected_rtp: Option<RtpKind> = match detected_rtp_json {
                Some(raw) => Some(
                    serde_json::from_str(&raw)
                        .map_err(|e| format!("反序列化游戏 [{game_id}] detected_rtp 失败：{e}"))?,
                ),
                None => None,
            };
            let security_status: SecurityStatus = serde_json::from_str(&security_status_json)
                .map_err(|e| format!("反序列化游戏 [{game_id}] security_status 失败：{e}"))?;

            Ok(GameProfile {
                game_id,
                serial_code,
                title,
                storage_mode,
                exe_relative_path,
                cover_image_path,
                icon_png_base64,
                theme_color_hex,
                tags,
                is_favorite: is_favorite_int != 0,
                policy,
                detected_rtp,
                play_status,
                notes,
                detected_engine,
                total_play_seconds: total_play_i64.max(0) as u64,
                last_played_at,
                created_at,
                security_status,
            })
        })();

        Ok(parsed)
    }
}

fn enum_text(value: impl Serialize) -> Result<String, String> {
    match serde_json::to_value(value).map_err(|e| format!("序列化游戏档案枚举失败：{e}"))?
    {
        serde_json::Value::String(name) => Ok(name),
        _ => Err("游戏档案枚举必须序列化为字符串".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use galvault_core::{GameEngineKind, PlayStatus};

    const GAME_ID: &str = "alert-test";

    #[test]
    fn v101_games_schema_migrates_without_rewriting_legacy_data() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../target");
        let path = dir.join(format!("legacy-games-{}.db", Uuid::new_v4()));
        let legacy = Connection::open(&path).unwrap();
        let policy_json = r#"{"gpuMode":"softwareOnly","networkMode":"disabled","allowClipboard":false,"allowAudioInput":false,"allowVideoInput":false,"gameDirReadOnly":true,"useLocaleEmulator":false,"autoSnapshotOnExit":true,"enabledRuntimeModules":["lavFilters"]}"#;
        legacy
            .execute_batch(
                "CREATE TABLE games (
                game_id TEXT PRIMARY KEY,
                serial_code TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                storage_mode_json TEXT NOT NULL,
                exe_relative_path TEXT NOT NULL,
                cover_image_path TEXT,
                icon_png_base64 TEXT,
                theme_color_hex TEXT,
                tags_json TEXT NOT NULL,
                is_favorite INTEGER NOT NULL DEFAULT 0,
                policy_json TEXT NOT NULL,
                detected_rtp_json TEXT,
                total_play_seconds INTEGER NOT NULL DEFAULT 0,
                last_played_at TEXT,
                created_at TEXT NOT NULL,
                security_status_json TEXT NOT NULL
            );
            CREATE TABLE play_sessions (
                session_id TEXT PRIMARY KEY,
                game_id TEXT NOT NULL,
                sandbox_id TEXT NOT NULL,
                started_at TEXT NOT NULL,
                ended_at TEXT,
                duration_seconds INTEGER NOT NULL DEFAULT 0,
                exit_status TEXT NOT NULL,
                exit_code INTEGER,
                FOREIGN KEY (game_id) REFERENCES games(game_id) ON DELETE CASCADE
            );",
            )
            .unwrap();
        legacy
            .execute(
                r#"INSERT INTO games VALUES (
                'legacy', 'GV-042', '旧游戏', '{"kind":"managedInVault"}', 'Game.exe',
                'cover.png', 'aWNvbg==', '#112233', '["旧标签"]', 1, ?1, '"rpgMakerXp"',
                123, '2026-01-02', '2026-01-01', '{"kind":"clean"}'
            )"#,
                [policy_json],
            )
            .unwrap();
        legacy.execute(
            "INSERT INTO play_sessions VALUES (
                'old-session', 'legacy', 'old-sandbox', '2026-01-01', '2026-01-02', 123, 'completed', 0
            )",
            [],
        ).unwrap();
        drop(legacy);

        let mut db = VaultDb::open(&path).unwrap();
        let mut game = db.get_game("legacy").unwrap().unwrap();
        assert_eq!(game.serial_code, "GV-042");
        assert_eq!(game.title, "旧游戏");
        assert_eq!(game.storage_mode, GameStorageMode::ManagedInVault);
        assert_eq!(game.exe_relative_path, "Game.exe");
        assert_eq!(game.cover_image_path.as_deref(), Some("cover.png"));
        assert_eq!(game.icon_png_base64.as_deref(), Some("aWNvbg=="));
        assert_eq!(game.theme_color_hex.as_deref(), Some("#112233"));
        assert_eq!(game.tags, ["旧标签"]);
        assert!(game.is_favorite);
        assert_eq!(game.detected_rtp, Some(RtpKind::RpgMakerXp));
        assert_eq!(game.total_play_seconds, 123);
        assert_eq!(game.last_played_at.as_deref(), Some("2026-01-02"));
        assert_eq!(game.created_at, "2026-01-01");
        assert_eq!(game.security_status, SecurityStatus::Clean);
        assert_eq!(game.play_status, PlayStatus::Unplayed);
        assert_eq!(game.notes, None);
        assert_eq!(game.detected_engine, None);
        assert_eq!(game.policy.gpu_mode, galvault_core::GpuMode::SoftwareOnly);
        assert!(game.policy.game_dir_read_only);
        assert_eq!(
            game.policy.enabled_runtime_modules,
            [galvault_core::RuntimeModuleId::LavFilters]
        );
        assert!(game.policy.launch_args.is_empty());
        assert_eq!(game.policy.memory_mb, None);
        assert!(game.policy.local_save_subdirs.is_empty());
        assert_eq!(db.get_last_run_diagnostics("legacy").unwrap(), None);
        let stored_policy: String = db
            .conn
            .query_row(
                "SELECT policy_json FROM games WHERE game_id = 'legacy'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored_policy, policy_json);
        assert_eq!(
            db.list_play_sessions("legacy").unwrap()[0].session_id,
            "old-session"
        );

        game.play_status = PlayStatus::OnHold;
        game.notes = Some("保留旧档案".into());
        game.detected_engine = Some(GameEngineKind::RpgMakerLegacy);
        game.policy.launch_args = vec!["--windowed".into()];
        game.policy.memory_mb = Some(4096);
        game.policy.local_save_subdirs = vec!["Save".into()];
        db.update_game(&game).unwrap();
        drop(db);

        let db = VaultDb::open(&path).unwrap();
        assert_eq!(db.list_games().unwrap(), [game]);
        assert_eq!(
            db.list_play_sessions("legacy").unwrap()[0].duration_seconds,
            123
        );
        drop(db);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn electron_engine_round_trips_as_plain_text() {
        let mut db = alert_db();
        let mut game = db.get_game(GAME_ID).unwrap().unwrap();
        assert_eq!(game.detected_engine, None);
        game.detected_engine = Some(GameEngineKind::Electron);
        db.update_game(&game).unwrap();
        let stored: String = db
            .conn
            .query_row(
                "SELECT detected_engine FROM games WHERE game_id = ?1",
                [GAME_ID],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored, "electron");
        assert_eq!(db.get_game(GAME_ID).unwrap(), Some(game));
    }

    #[test]
    fn malformed_diagnostics_are_reported_without_blocking_library_reads() {
        let db = alert_db();
        db.conn
            .execute(
                "UPDATE games SET last_diagnostics_json = 'invalid-json' WHERE game_id = ?1",
                [GAME_ID],
            )
            .unwrap();
        let err = db.get_last_run_diagnostics(GAME_ID).unwrap_err();
        assert!(
            err.contains(GAME_ID) && err.contains("last_diagnostics_json"),
            "{err}"
        );
        assert_eq!(db.get_game(GAME_ID).unwrap().unwrap().game_id, GAME_ID);
    }

    fn alert_db() -> VaultDb {
        let mut db = VaultDb {
            conn: Connection::open_in_memory().unwrap(),
        };
        db.init_schema().unwrap();
        db.insert_game(&GameProfile {
            game_id: GAME_ID.to_string(),
            serial_code: "GV-001".to_string(),
            title: "告警事务测试".to_string(),
            storage_mode: GameStorageMode::ManagedInVault,
            exe_relative_path: "Game.exe".to_string(),
            cover_image_path: None,
            icon_png_base64: None,
            theme_color_hex: None,
            tags: Vec::new(),
            is_favorite: false,
            policy: SandboxPolicy::default(),
            detected_rtp: None,
            play_status: Default::default(),
            notes: None,
            detected_engine: None,
            total_play_seconds: 0,
            last_played_at: None,
            created_at: "2026-01-01".to_string(),
            security_status: SecurityStatus::Clean,
        })
        .unwrap();
        db
    }

    fn alert(id: &str, date: &str) -> SecurityAlert {
        SecurityAlert {
            alert_id: id.to_string(),
            game_id: GAME_ID.to_string(),
            created_at: date.to_string(),
            resolved: false,
            entries: vec![SuspiciousFileEntry {
                relative_path: format!("{id}.exe"),
                extension: "exe".to_string(),
                size_bytes: 1,
                detected_at: date.to_string(),
            }],
        }
    }

    fn persisted_status(db: &VaultDb) -> SecurityStatus {
        let json: String = db
            .conn
            .query_row(
                "SELECT security_status_json FROM games WHERE game_id = ?1",
                [GAME_ID],
                |row| row.get(0),
            )
            .unwrap();
        serde_json::from_str(&json).unwrap()
    }

    #[test]
    fn security_alert_writes_roll_back_if_game_status_update_fails() {
        let mut db = alert_db();
        let original = alert("original", "2026-01-01");
        db.insert_security_alert(&original).unwrap();
        let status = SecurityStatus::SuspiciousAlert { count: 1 };
        assert_eq!(persisted_status(&db), status);
        db.conn
            .execute_batch(
                "CREATE TRIGGER fail_status BEFORE UPDATE OF security_status_json ON games
             BEGIN SELECT RAISE(ABORT, 'blocked status update'); END;",
            )
            .unwrap();

        let new_alert = alert("new", "2026-01-02");
        for result in [
            db.insert_security_alert(&new_alert),
            db.resolve_security_alert(&original.alert_id).map(|_| ()),
            db.resolve_all_game_alerts(GAME_ID).map(|_| ()),
            db.upsert_unresolved_security_alert(GAME_ID, new_alert.entries, &new_alert.created_at)
                .map(|_| ()),
        ] {
            assert!(result.unwrap_err().contains("blocked status update"));
            assert_eq!(
                db.list_security_alerts(false).unwrap(),
                std::slice::from_ref(&original)
            );
            assert_eq!(persisted_status(&db), status);
        }
    }

    #[test]
    fn security_alert_merge_rolls_back_if_resolving_a_duplicate_fails() {
        let mut db = alert_db();
        let older = alert("older", "2026-01-01");
        let middle = alert("middle", "2026-01-02");
        let latest = alert("latest", "2026-01-03");
        for row in [&older, &middle, &latest] {
            db.insert_security_alert(row).unwrap();
        }
        db.conn
            .execute_batch(
                "CREATE TRIGGER fail_duplicate BEFORE UPDATE OF resolved ON security_alerts
             WHEN OLD.alert_id = 'older'
             BEGIN SELECT RAISE(ABORT, 'blocked duplicate resolution'); END;",
            )
            .unwrap();

        let refreshed = alert("refresh", "2026-01-04");
        let error = db
            .upsert_unresolved_security_alert(GAME_ID, refreshed.entries, &refreshed.created_at)
            .unwrap_err();
        assert!(error.contains("blocked duplicate resolution"));
        assert_eq!(
            db.list_security_alerts(false).unwrap(),
            [latest, middle, older]
        );
        assert_eq!(
            persisted_status(&db),
            SecurityStatus::SuspiciousAlert { count: 3 }
        );
    }
}
