import type {
  ActiveSessionInfo,
  GameProfile,
  RuntimeModuleId,
  SandboxPolicy,
  UpdateGameProfileRequest,
} from "../types/models";

export function isGameStartupLocked(
  gameId: string,
  launchingGameId: string | null,
  activeSession: Pick<ActiveSessionInfo, "gameId"> | null
): boolean {
  return launchingGameId === gameId || activeSession?.gameId === gameId;
}

export type GameEdit = (current: GameProfile) => Omit<UpdateGameProfileRequest, "gameId">;
export type PolicyEdit = (current: SandboxPolicy) => Partial<SandboxPolicy>;
interface GameWriteVersion {
  fields: ReadonlyMap<keyof GameProfile, number>;
  directSecurityVersion: number;
}
export type GameWriteVersions = Map<string, GameWriteVersion>;

/** 串行队列出队时再次检查，避免排队期间开始运行后发出重启策略变更。 */
export function guardGameStartupEdit(changes: ReturnType<GameEdit>, startupLocked: boolean): ReturnType<GameEdit> {
  if (startupLocked && (changes.exeRelativePath != null ||
    Object.keys(changes.policy ?? {}).some((field) => field !== "autoSnapshotOnExit"))) {
    throw new Error("需关闭沙盒后修改启动配置。");
  }
  return changes;
}

export function recordGameWrite(versions: GameWriteVersions, gameId: string, patch: Partial<GameProfile>) {
  const previous = versions.get(gameId);
  const fields = new Map(previous?.fields);
  for (const field of Object.keys(patch) as (keyof GameProfile)[]) {
    fields.set(field, (fields.get(field) ?? 0) + 1);
  }
  const directSecurityVersion = (previous?.directSecurityVersion ?? 0) + (patch.securityStatus && !patch.policy ? 1 : 0);
  versions.set(gameId, { fields, directSecurityVersion });
}

export function confirmedGameVisuals({ iconPngBase64, themeColorHex, detectedRtp }: GameProfile) {
  return { iconPngBase64, themeColorHex, detectedRtp };
}

export function confirmedGameEdit(
  updated: GameProfile,
  changes: ReturnType<GameEdit>,
  syncSecurityStatus = true,
): Partial<GameProfile> {
  return {
    ...(changes.title != null ? { title: updated.title } : {}),
    ...(changes.exeRelativePath != null ? {
      exeRelativePath: updated.exeRelativePath,
      detectedEngine: updated.detectedEngine,
      ...confirmedGameVisuals(updated),
    } : {}),
    ...(changes.coverImagePath != null || changes.clearCoverImage ? { coverImagePath: updated.coverImagePath } : {}),
    ...(changes.tags != null ? { tags: updated.tags } : {}),
    ...(changes.isFavorite != null ? { isFavorite: updated.isFavorite } : {}),
    ...(changes.playStatus != null ? { playStatus: updated.playStatus } : {}),
    ...(changes.notes !== undefined ? { notes: updated.notes } : {}),
    ...(changes.policy != null ? { policy: updated.policy } : {}),
    ...(changes.policy != null && syncSecurityStatus
      ? { securityStatus: updated.securityStatus } : {}),
  };
}

export function mergeRefreshedGames(
  loaded: GameProfile[],
  current: GameProfile[],
  readVersions: ReadonlyMap<string, GameWriteVersion>,
  writeVersions: ReadonlyMap<string, GameWriteVersion>,
): GameProfile[] {
  const newer = new Map(current
    .filter(({ gameId }) => readVersions.get(gameId) !== writeVersions.get(gameId))
    .map((game) => [game.gameId, game]));
  const merged = loaded.map((game) => {
    const confirmed = newer.get(game.gameId);
    if (!confirmed) return game;
    newer.delete(game.gameId);
    const read = readVersions.get(game.gameId);
    const written = writeVersions.get(game.gameId);
    // 策略回执中的普通状态仍允许巡检读到的红标生效，显式安全操作的回执优先。
    const keepRefreshedAlert = game.securityStatus?.kind === "suspiciousAlert"
      && confirmed.securityStatus?.kind !== "suspiciousAlert"
      && (written?.directSecurityVersion ?? 0) === (read?.directSecurityVersion ?? 0);
    // 迟到的刷新只保留发起读取后确认的字段。
    return { ...game, ...Object.fromEntries(
      [...(written?.fields ?? [])]
        .filter(([field, version]) => version !== read?.fields.get(field) && (field !== "securityStatus" || !keepRefreshedAlert))
        .map(([field]) => [field, confirmed[field]])
    ) };
  });
  return merged.concat([...newer.values()]);
}

export function createGameUpdateQueue(
  save: (request: UpdateGameProfileRequest) => Promise<GameProfile>,
  writeVersions?: ReadonlyMap<string, GameWriteVersion>,
) {
  const pending = new Map<string, Promise<void>>();

  return (
    gameId: string,
    readCurrent: () => GameProfile,
    edit: GameEdit,
    confirm: (updated: GameProfile, changes: ReturnType<GameEdit>, syncSecurityStatus: boolean) => void,
  ): Promise<GameProfile> => {
    const result = (pending.get(gameId) ?? Promise.resolve()).then(async () => {
      const current = readCurrent();
      const changes = edit(current);
      if (!Object.keys(changes).length) return current;
      const directSecurityVersion = writeVersions?.get(gameId)?.directSecurityVersion ?? 0;
      const updated = await save({ ...changes, gameId });
      // 安全状态在请求期间已被更新时，迟到的策略回执仍可确认策略本身。
      confirm(updated, changes, directSecurityVersion === (writeVersions?.get(gameId)?.directSecurityVersion ?? 0));
      return updated;
    });
    // 失败交由调用方处理，后续操作仍从当前已确认档案开始。
    const tail = result.then(() => {}, () => {});
    pending.set(gameId, tail);
    void tail.then(() => {
      if (pending.get(gameId) === tail) pending.delete(gameId);
    });
    return result;
  };
}

export function editRuntimeModule(
  policy: SandboxPolicy,
  moduleId: RuntimeModuleId,
  checked: boolean
): Partial<SandboxPolicy> {
  const modules = new Set(policy.enabledRuntimeModules);
  if (checked) modules.add(moduleId);
  else modules.delete(moduleId);
  return {
    enabledRuntimeModules: [...modules],
    ...(moduleId === "localeEmulator" && !checked ? { useLocaleEmulator: false } : {}),
  };
}

export function editGameBasics(
  current: GameProfile,
  title: string,
  exeRelativePath: string,
  startupLocked: boolean
): Omit<UpdateGameProfileRequest, "gameId"> {
  return {
    ...(title !== current.title ? { title } : {}),
    ...(!startupLocked && exeRelativePath !== current.exeRelativePath ? { exeRelativePath } : {}),
  };
}
