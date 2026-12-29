import { useLayoutEffect, useRef, useState, type FormEvent } from "react";
import { tauriClient } from "../api/tauriClient";
import { classifyPatchSourcePath, type ApplyGamePatchRequest, type ApplyGamePatchResult, type GameProfile } from "../types/models";
import { describeSecurityStatus } from "../utils/formatters";
import { createRequestSequence } from "../utils/interactionGuards";
import { buildPatchRequest } from "../utils/patchRequest";
import type { WithRefreshWarning } from "../utils/libraryActions";
import { compareExeCandidates } from "../utils/startupSettings";
import { EngineDetectionBadge } from "./EngineDetectionBadge";
import { Win98FolderIcon } from "./Win98Icons";
import { NativeModal } from "./NativeModal";

interface PatchGameModalProps {
  game: GameProfile;
  unavailableReason: string | null;
  previousCandidates: readonly string[] | null;
  onApply: (req: ApplyGamePatchRequest) => Promise<WithRefreshWarning<ApplyGamePatchResult>>;
  onReviewMainExe: () => void;
  onOpenSecurity: () => void;
  onClose: () => void;
}

export function PatchGameModal({
  game, unavailableReason, previousCandidates, onApply, onReviewMainExe, onOpenSecurity, onClose,
}: PatchGameModalProps) {
  const [source, setSource] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [installerArgs, setInstallerArgs] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<{
    result: WithRefreshWarning<ApplyGamePatchResult>;
    before: readonly string[] | null;
  } | null>(null);
  const busyRef = useRef(false);
  const pickerSequence = useRef(createRequestSequence());
  const sourceKind = classifyPatchSourcePath(source);

  useLayoutEffect(() => () => { pickerSequence.current.advance(); }, []);

  const changeSource = (path: string) => {
    pickerSequence.current.advance();
    setSource(path);
    setPassword("");
    setShowPassword(false);
    setInstallerArgs("");
    setError(null);
  };

  const browse = async () => {
    const sequence = pickerSequence.current;
    const generation = sequence.advance();
    try {
      const path = await tauriClient.pickFileDialog("importPackage", "选择补丁压缩包或安装程序");
      if (path && sequence.isCurrent(generation)) changeSource(path);
    } catch (err) {
      if (sequence.isCurrent(generation)) setError(err instanceof Error ? err.message : String(err));
    }
  };

  const dismiss = () => {
    if (!busyRef.current) onClose();
  };

  const applyPatch = async (event: FormEvent) => {
    event.preventDefault();
    if (busyRef.current || unavailableReason || outcome) return;
    const generation = pickerSequence.current.advance();
    const isCurrent = () => pickerSequence.current.isCurrent(generation);
    setError(null);
    try {
      const request = buildPatchRequest(game.gameId, source, password, installerArgs);
      setShowPassword(false);
      busyRef.current = true;
      setBusy(true);
      const result = await onApply(request);
      if (!isCurrent()) return;
      setPassword("");
      setInstallerArgs("");
      setOutcome({ result, before: previousCandidates });
    } catch (err) {
      if (isCurrent()) setError(err instanceof Error ? err.message : String(err));
    } finally {
      busyRef.current = false;
      if (isCurrent()) setBusy(false);
    }
  };

  const result = outcome?.result;
  const delta = outcome?.before && compareExeCandidates(outcome.before, outcome.result.exeCandidates);
  const postCheckWarning = result?.postCheckWarning?.trim();
  const hasAlert = result?.securityStatus.kind === "suspiciousAlert" && result.securityStatus.count > 0;

  return (
    <NativeModal open onClose={dismiss} title="安全打补丁" subtitle={game.title} busy={busy} allowBackdropDismiss={false}>
      <div className="space-y-2 text-xs">
        {result ? (
          <div className="space-y-3">
            <p className="font-semibold" role="status">补丁已执行，退出码 {result.exitCode}。</p>
            {result.refreshWarning && <p role="alert" className="gv-notice gv-warning break-all">{result.refreshWarning}</p>}
            {postCheckWarning && (
              <p role="alert" className="gv-notice gv-warning break-all font-semibold">
                补丁已应用，无需重复执行。复核未完成，请核对主程序并在安全中心重新扫描。{postCheckWarning}
              </p>
            )}
            {result.cleanupWarning?.trim() && (
              <p role="status" className="gv-notice gv-warning break-all">
                {!postCheckWarning && "补丁已应用，无需重复执行。"}{result.cleanupWarning}
              </p>
            )}
            <fieldset className="w98-groupbox">
              <legend>主程序与引擎复核</legend>
              {result.mainExeExists ? <p>档案中的主启动程序仍存在。</p> : (
                <div role="alert" className="gv-notice gv-warning space-y-2">
                  <p>{postCheckWarning ? "尚未确认原主启动程序是否存在。" : "原主启动程序已找不到，补丁可能更改了路径。"}请核对候选程序，并在「高级启动」中更新主启动程序。</p>
                  <button type="button" onClick={onReviewMainExe} className="gv-action">核对主启动程序</button>
                </div>
              )}
              {result.engineDetection ? <EngineDetectionBadge detection={result.engineDetection} /> : !postCheckWarning && <p>补丁后扫描未识别到引擎。</p>}
              <p className="font-semibold">{postCheckWarning && !result.exeCandidates.length
                ? "候选程序列表待核实" : `补丁后的候选程序（${result.exeCandidates.length}）`}</p>
              {!postCheckWarning && delta && (
                <p className="text-[var(--gv-text-secondary)]">{delta.added.length || delta.removed.length
                  ? `新增 ${delta.added.length} 项，移除 ${delta.removed.length} 项。` : "候选程序无变化。"}</p>
              )}
              {result.exeCandidates.length > 0 && (
                <ul className="w98-sunken gv-detail-list max-h-36 select-text overflow-y-auto break-all font-mono">
                  {result.exeCandidates.map((path) => <li key={path}>{path}</li>)}
                </ul>
              )}
            </fieldset>
            <div className={`gv-notice space-y-2 ${hasAlert ? "gv-alert" : postCheckWarning || result.securityStatus.kind === "networkingEnabled" ? "gv-warning" : "gv-ready"}`}>
              <p className="font-semibold">
                安全状态 · {postCheckWarning && !hasAlert ? "复核未完成" : describeSecurityStatus(result.securityStatus, false).shortLabel}
              </p>
              {(hasAlert || postCheckWarning) && <button type="button" className="gv-action gv-action-blue" onClick={onOpenSecurity}>前往安全中心核查</button>}
            </div>
            <div className="gv-dialog-actions">
              <button type="button" onClick={dismiss} className="w98-btn-default">完成</button>
            </div>
          </div>
        ) : (
          <>
            <p className="gv-notice gv-warning">
              补丁将在<strong>断网隔离沙盒</strong>中运行。沙盒只向补丁开放游戏本体的写入权限，<strong>绝不挂载玩家存档仓与注册表</strong>。
              游戏本体内的存档子目录随游戏文件一起开放，补丁可以修改其中的文件。
            </p>
            <form onSubmit={applyPatch} className="space-y-3">
              <fieldset disabled={busy} className="w98-groupbox">
                <legend>补丁来源和执行选项</legend>
                <div className="flex items-end gap-2">
                  <label className="flex-1 min-w-0 space-y-1.5">
                    <span className="block font-medium">补丁压缩包、分卷或安装器</span>
                    <input required autoFocus className="gv-field block w-full font-mono" value={source}
                      onChange={(e) => changeSource(e.target.value)} spellCheck={false} placeholder=".zip / .7z / .rar / .001 / .exe / .msi" />
                  </label>
                  <button type="button" onClick={() => void browse()} className="gv-action"><Win98FolderIcon className="size-4" />浏览…</button>
                </div>
                {sourceKind === "archive" && (
                  <label className="block space-y-1.5">
                    <span className="block font-medium">解压密码（可选）</span>
                    <div className="flex items-center gap-1">
                      <input
                        name="archivePassword"
                        type={showPassword ? "text" : "password"}
                        autoComplete="off"
                        className="gv-field flex-1 font-mono"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                      />
                      <button
                        type="button"
                        disabled={busy}
                        aria-pressed={showPassword}
                        aria-label={showPassword ? "隐藏解压密码" : "显示解压密码"}
                        onClick={() => setShowPassword((visible) => !visible)}
                        className="gv-action px-2"
                      >
                        {showPassword ? "隐藏" : "显示"}
                      </button>
                    </div>
                  </label>
                )}
                {sourceKind === "installer" && (
                  <label className="block space-y-1.5">
                    <span className="block font-medium">安装器参数（可选）</span>
                    <input className="gv-field w-full font-mono" value={installerArgs} onChange={(e) => setInstallerArgs(e.target.value)}
                      spellCheck={false} placeholder="用双引号包住含空格的值" />
                  </label>
                )}
              </fieldset>
              {error && <p role="alert" className="gv-notice gv-alert">{error}</p>}
              {busy ? (
                <p role="status" className="text-[var(--gv-text-secondary)]">
                  {sourceKind === "installer" ? "正在隔离打补丁，请在沙盒内完成并退出安装向导。" : "正在断网沙盒内解压并应用补丁。"}
                </p>
              ) : unavailableReason && <p role="status" className="text-[var(--gv-warning)]">{unavailableReason}</p>}
              <div className="gv-dialog-actions">
                <button type="button" onClick={dismiss} disabled={busy} className="gv-action">取消</button>
                <button type="submit" disabled={busy || Boolean(unavailableReason) || sourceKind === "folder"}
                  className="w98-btn-default">
                  {busy ? "正在执行…" : "开始打补丁"}
                </button>
              </div>
            </form>
          </>
        )}
      </div>
    </NativeModal>
  );
}
