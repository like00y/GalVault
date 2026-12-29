import type { ExternalSaveTargetSlot, GameScreenshot, GameStorageMode, ImportExternalSaveRequest } from "../types/models";
import type { GameEdit } from "./gameUpdates";

export function createScreenshotRequests() {
  const pending = new Map<string, Promise<GameScreenshot[]>>();
  const keyOf = (vaultPath: string, gameId: string) => JSON.stringify([vaultPath, gameId]);

  return {
    get: (vaultPath: string, gameId: string) => pending.get(keyOf(vaultPath, gameId)),
    list(vaultPath: string, gameId: string, read: () => Promise<GameScreenshot[]>) {
      const key = keyOf(vaultPath, gameId);
      const existing = pending.get(key);
      if (existing) return existing;
      const request = read().finally(() => { pending.delete(key); });
      pending.set(key, request);
      return request;
    },
  };
}

export const EXTERNAL_SAVE_SLOTS = {
  appDataRoaming: "AppData / Roaming",
  appDataLocal: "AppData / Local",
  appDataLocalLow: "AppData / LocalLow",
  documents: "文档（Documents）",
  savedGames: "保存的游戏（Saved Games）",
  localSaveSubdir: "本体存档子目录",
} satisfies Record<ExternalSaveTargetSlot["kind"], string>;

export const LOCAL_SAVE_UNCONFIGURED = "请先在启动设置中添加本体存档子目录。";

export function buildExternalSaveRequest(
  gameId: string,
  source: { kind: "folder" | "zip"; path: string },
  slot: ExternalSaveTargetSlot["kind"],
  relativePath: string,
  localSaveSubdirs: readonly string[],
): ImportExternalSaveRequest {
  if (!source.path.trim()) throw new Error("请选择存档来源。");
  if (source.kind === "zip" && !/\.zip$/i.test(source.path)) {
    throw new Error("请选择标准 .zip 存档包。");
  }
  if (!Object.hasOwn(EXTERNAL_SAVE_SLOTS, slot)) throw new Error("请选择有效的目标槽位。");
  if (slot !== "localSaveSubdir") return { gameId, sourcePath: source.path, targetSlot: { kind: slot } };
  if (!localSaveSubdirs.length) throw new Error(LOCAL_SAVE_UNCONFIGURED);
  if (!relativePath || !localSaveSubdirs.includes(relativePath)) {
    throw new Error("请选择已配置的本体存档子目录。");
  }
  return { gameId, sourcePath: source.path, targetSlot: { kind: slot, relativePath } };
}

export const MAX_GAME_NOTES_CHARS = 2000;

export function countNotesCharacters(text: string): number {
  return Array.from(text).length;
}

export function gameNotesEdit(gameId: string, text: string): GameEdit {
  if (countNotesCharacters(text) > MAX_GAME_NOTES_CHARS) {
    throw new Error(`攻略备忘最多 ${MAX_GAME_NOTES_CHARS} 字符。`);
  }
  const notes = text.trim() ? text : null;
  return (current) => {
    if (current.gameId !== gameId) throw new Error("攻略备忘所属的游戏已变更。");
    return { notes };
  };
}

export function snapshotZipFileName(title: string): string {
  const safeTitle = title.trim().replace(/[<>:"/\\|?*\u0000-\u001f]/g, "_").replace(/[. ]+$/, "");
  return `${Array.from(safeTitle).slice(0, 80).join("") || "GalVault"}_save.zip`;
}

export function snapshotRestoreLocalSaveWarning(
  localSaveSubdirs: readonly string[] | undefined,
  storageKind: GameStorageMode["kind"],
): string | null {
  if (!localSaveSubdirs?.length) return null;
  const folders = localSaveSubdirs.map((path) => `「${path}」`).join("、");
  const location = storageKind === "externalReference" ? "外部游戏目录（原地引用）" : "保险库托管游戏目录";
  return `快照记录的本体存档子目录（${folders}）会完整恢复到拍摄时的状态。若快照记录某个目录在拍摄时不存在，回滚会移除当前的该目录及其中所有文件。此操作会直接改动${location}。`;
}

export function snapshotListErrorMessage(error: unknown): string {
  const message = error instanceof Error ? error.message : typeof error === "string" ? error : "";
  return message.trim() || "暂时无法读取快照记录，请重试。";
}
