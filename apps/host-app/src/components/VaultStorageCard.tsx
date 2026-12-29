import { Win98VaultLargeIcon } from "./Win98Icons";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { tauriClient } from "../api/tauriClient";
import type { OrphanStagingCleanup, VaultStorageStats } from "../types/models";
import { formatBytes } from "../utils/formatters";
import { createRequestScope, createRequestSequence } from "../utils/interactionGuards";
import { vaultStoragePartitions } from "../utils/vaultStorage";

interface VaultStorageCardProps {
  vaultPath: string;
  enabled: boolean;
  sandboxBusyReason: string | null;
}

function byteLabel(bytes: number) {
  return `${formatBytes(bytes)}（${bytes.toLocaleString("zh-CN")} 字节）`;
}

export function VaultStorageCard({ vaultPath, enabled, sandboxBusyReason }: VaultStorageCardProps) {
  const [stats, setStats] = useState<VaultStorageStats | null>(null);
  const [loading, setLoading] = useState(false);
  const [statsError, setStatsError] = useState<string | null>(null);
  const [directoryError, setDirectoryError] = useState<string | null>(null);
  const [cleaning, setCleaning] = useState(false);
  const [cleanup, setCleanup] = useState<OrphanStagingCleanup | null>(null);
  const [cleanupError, setCleanupError] = useState<string | null>(null);
  const [scope] = useState(createRequestScope);
  const sequence = useRef(createRequestSequence());
  const sandboxBusy = Boolean(sandboxBusyReason);

  useLayoutEffect(() => {
    if (!enabled) return;
    return scope.open(vaultPath);
  }, [enabled, scope, vaultPath]);

  const refresh = useCallback(async () => {
    const isCurrentVault = scope.capture(vaultPath);
    if (!isCurrentVault()) return;
    const generation = sequence.current.advance();
    const isCurrent = () => isCurrentVault() && sequence.current.isCurrent(generation);
    setLoading(true);
    setStatsError(null);
    try {
      const result = await tauriClient.getVaultStorageStats();
      if (isCurrent()) setStats(result);
    } catch (err) {
      if (isCurrent()) {
        setStats(null);
        setStatsError(`无法读取保险库空间：${err instanceof Error ? err.message : String(err)}`);
      }
    } finally {
      if (isCurrent()) setLoading(false);
    }
  }, [scope, vaultPath]);

  useEffect(() => {
    if (enabled) void refresh();
  }, [enabled, refresh, sandboxBusy]);

  useEffect(() => {
    if (!enabled) setCleaning(false);
  }, [enabled]);

  async function openRoot() {
    const isCurrent = scope.capture(vaultPath);
    if (!isCurrent()) return;
    setDirectoryError(null);
    try {
      await tauriClient.openSafeHostDirectory({ kind: "vaultRoot" });
    } catch (err) {
      if (isCurrent()) setDirectoryError(`暂时无法打开保险库根目录：${err instanceof Error ? err.message : String(err)}`);
    }
  }

  async function cleanupStaging() {
    const isCurrent = scope.capture(vaultPath);
    if (!isCurrent() || sandboxBusyReason || cleaning || loading || !stats?.orphanStagingCount) return;
    setCleaning(true);
    setCleanup(null);
    setCleanupError(null);
    try {
      const result = await tauriClient.cleanupOrphanStaging();
      if (isCurrent()) setCleanup(result);
    } catch (err) {
      if (isCurrent()) setCleanupError(`清理暂存失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      if (isCurrent()) {
        await refresh();
        if (isCurrent()) setCleaning(false);
      }
    }
  }

  return (
    <fieldset className="w98-groupbox" aria-busy={loading || cleaning}>
      <legend>保险库空间占用明细</legend>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Win98VaultLargeIcon />
          {enabled && stats && <p>总占用 <strong className="font-mono">{byteLabel(stats.totalBytes)}</strong></p>}
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" disabled={!enabled || loading || cleaning} onClick={() => void refresh()} className="gv-action">
            {loading ? "读取中…" : "刷新统计"}
          </button>
          <button type="button" disabled={!enabled} onClick={() => void openRoot()} className="gv-action">打开保险库根目录</button>
        </div>
      </div>
      {directoryError && <p role="alert" className="gv-notice gv-alert">{directoryError}</p>}
      {statsError && <p role="alert" className="gv-notice gv-alert">{statsError}</p>}
      {!enabled && <p className="text-[var(--gv-text-secondary)]">等待当前保险库就绪…</p>}
      {enabled && stats && (
        <ul className="w98-sunken gv-detail-list">
          {vaultStoragePartitions(stats).map(({ key, label, bytes, percent }) => {
            const percentLabel = percent > 0 && percent < 0.1 ? "< 0.1%" : `${percent.toFixed(1)}%`;
            return (
              <li key={key} className="gv-disk-row">
                <div className="flex flex-wrap justify-between gap-x-2">
                  <span>{label}</span>
                  <span className="tabular-nums text-[var(--gv-text-secondary)]">{byteLabel(bytes)} · {percentLabel}</span>
                </div>
                <progress aria-label={`${label}占比`} value={percent} max={100} className="gv-progress block w-full" />
              </li>
            );
          })}
        </ul>
      )}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="space-y-1">
            <h3 className="font-semibold">清理孤立暂存</h3>
            <p className="text-[var(--gv-text-secondary)]">
              {enabled && stats ? `检测到 ${stats.orphanStagingCount} 个目录，占用 ${byteLabel(stats.orphanStagingBytes)}。` : "等待空间统计。"}
            </p>
          </div>
          <button type="button" disabled={!enabled || cleaning || loading || Boolean(sandboxBusyReason) || !stats?.orphanStagingCount}
            onClick={() => void cleanupStaging()} className="gv-danger-button">
            {cleaning ? "正在清理…" : "清理孤立暂存"}
          </button>
        </div>
        {sandboxBusyReason && <p className="text-[var(--gv-warning)]">{sandboxBusyReason}</p>}
        {cleanupError && <p role="alert" className="gv-notice gv-alert">{cleanupError}</p>}
        {cleanup && (
          <p role="status">已清理 {cleanup.removedCount} 个目录，释放 {byteLabel(cleanup.reclaimedBytes)}
            {cleanup.skippedCount > 0 ? `，跳过 ${cleanup.skippedCount} 个目录。` : "。"}</p>
        )}
      </div>
    </fieldset>
  );
}
