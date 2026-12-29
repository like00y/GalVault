import type { GameEngineKind, SecurityStatus } from "../types/models";

const ENGINE_NAMES: Record<GameEngineKind, string> = {
  kirikiri: "吉里吉里 (Kirikiri)",
  bgiEthornell: "BGI / Ethornell",
  artemis: "Artemis",
  yuRis: "YU-RIS",
  renPy: "Ren'Py",
  tyranoScript: "TyranoScript / TyranoBuilder",
  unity: "Unity",
  godot: "Godot",
  rpgMakerMvMz: "RPG Maker MV / MZ",
  rpgMakerLegacy: "RPG Maker 旧版",
  wolfRpg: "WOLF RPG Editor",
  gameMaker: "GameMaker Studio",
  electron: "Electron (Chromium)",
};

export function formatGameEngine(engine: GameEngineKind): string {
  return ENGINE_NAMES[engine];
}

/** 格式化累计游玩时长（面向书架控制台与列表展示） */
export function formatPlayDuration(totalSeconds: number): string {
  if (!Number.isFinite(totalSeconds) || totalSeconds <= 0) {
    return "尚未游玩";
  }
  if (totalSeconds < 60) {
    return `${Math.floor(totalSeconds)} 秒`;
  }
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  if (hours === 0) {
    return `${minutes} 分钟`;
  }
  if (minutes === 0) {
    return `${hours} 小时`;
  }
  return `${hours} 小时 ${minutes} 分`;
}

/** 格式化沙盒实时运行计时器 HH:MM:SS */
export function formatLiveTimer(elapsedSeconds: number): string {
  const safe = Math.max(0, Math.floor(elapsedSeconds));
  const h = Math.floor(safe / 3600);
  const m = Math.floor((safe % 3600) / 60);
  const s = safe % 60;
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(h)}:${pad(m)}:${pad(s)}`;
}

/** 格式化 ISO 时间戳为直观中文时间 */
export function formatRelativeOrDate(iso: string | null): string {
  if (!iso) {
    return "从未启动";
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  const now = Date.now();
  const diffSec = Math.floor((now - date.getTime()) / 1000);
  if (diffSec >= 0 && diffSec < 60) {
    return "刚刚";
  }
  if (diffSec >= 60 && diffSec < 3600) {
    return `${Math.floor(diffSec / 60)} 分钟前`;
  }
  if (diffSec >= 3600 && diffSec < 86400) {
    return `${Math.floor(diffSec / 3600)} 小时前`;
  }
  if (diffSec >= 86400 && diffSec < 86400 * 7) {
    return `${Math.floor(diffSec / 86400)} 天前`;
  }
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, "0");
  const d = String(date.getDate()).padStart(2, "0");
  const hh = String(date.getHours()).padStart(2, "0");
  const mm = String(date.getMinutes()).padStart(2, "0");
  return `${y}-${m}-${d} ${hh}:${mm}`;
}

/** 格式化文件字节大小 */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0 B";
  }
  const units = ["B", "KB", "MB", "GB"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

/** 获取安全状态的语义文案与色调等级 */
export function describeSecurityStatus(
  status: SecurityStatus,
  isRunningThisGame: boolean
): {
  tone: "emerald" | "amber" | "coral";
  shortLabel: string;
  detailLabel: string;
} {
  if (status.kind === "suspiciousAlert") {
    return {
      tone: "coral",
      shortLabel: `安全告警 (${status.count})`,
      detailLabel: `存档仓检出 ${status.count} 个可疑可执行/脚本文件`,
    };
  }
  if (status.kind === "networkingEnabled") {
    return {
      tone: "amber",
      shortLabel: isRunningThisGame ? "联网沙盒运行中" : "已开启联网",
      detailLabel: "单游戏已显式允许访问网络（琥珀提醒）",
    };
  }
  return {
    tone: "emerald",
    shortLabel: isRunningThisGame ? "断网沙盒运行中" : "断网隔离",
    detailLabel: "未检出未解决告警，当前断网。",
  };
}
