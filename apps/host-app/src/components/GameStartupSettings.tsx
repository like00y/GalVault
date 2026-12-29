import { Win98RightIcon, Win98SettingsIcon } from "./Win98Icons";
import { useId, useState, type FormEvent, type ReactNode } from "react";
import type { SandboxPolicy } from "../types/models";
import {
  hasSandboxWeakeningLaunchArg, MAX_LOCAL_SAVE_SUBDIRS, MEMORY_PRESETS_MB,
  parseMemoryQuota, validateLaunchArgs, validateLocalSaveSubdirs,
} from "../utils/startupSettings";
import { LaunchArgsWarning } from "./LaunchArgsWarning";

interface GameStartupSettingsProps {
  policy: SandboxPolicy;
  locked: boolean;
  saving: boolean;
  children: ReactNode;
  executableHint?: string;
  onEdit: (changes: Partial<SandboxPolicy>) => Promise<boolean>;
}

export function GameStartupSettings({ policy, locked, saving, children, executableHint, onEdit }: GameStartupSettingsProps) {
  const [argInput, setArgInput] = useState("");
  const [memoryInput, setMemoryInput] = useState("");
  const [saveDirInput, setSaveDirInput] = useState("");
  const [error, setError] = useState<string | null>(null);
  const argId = useId();
  const memoryId = useId();
  const saveDirId = useId();
  const { launchArgs, localSaveSubdirs } = policy;
  const memoryMb = policy.memoryMb ?? null;

  const save = async (changes: () => Partial<SandboxPolicy>, clear?: () => void) => {
    if (locked || saving) return;
    try {
      const patch = changes();
      setError(null);
      if (await onEdit(patch)) clear?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const addArgument = (event: FormEvent) => {
    event.preventDefault();
    save(() => {
      if (!argInput.trim()) throw new Error("请输入一条启动参数。");
      const next = [...launchArgs, argInput];
      validateLaunchArgs(next);
      return { launchArgs: next };
    }, () => setArgInput(""));
  };

  const addSaveDir = (event: FormEvent) => {
    event.preventDefault();
    save(() => ({ localSaveSubdirs: validateLocalSaveSubdirs([...localSaveSubdirs, saveDirInput]) }), () => setSaveDirInput(""));
  };

  const hasDraft = Boolean(argInput || memoryInput || saveDirInput);
  const readOnlySaves = policy.gameDirReadOnly && localSaveSubdirs.length > 0;
  const configured = [
    launchArgs.length ? `${launchArgs.length} 条参数` : null,
    memoryMb == null ? null : `${memoryMb} MB`,
    localSaveSubdirs.length ? `${localSaveSubdirs.length} 个目录` : null,
  ].filter(Boolean).join(" · ");
  const hint = error ? "请检查输入" : hasDraft ? "有未提交的输入"
    : executableHint || (readOnlySaves ? "本体存档目录只读" : configured);

  return (
    <details className="gv-disclosure">
      <summary>
        <Win98SettingsIcon />
        <span className="shrink-0">高级启动</span>
        <span className={`ml-auto text-right text-xs font-normal ${error ? "text-[var(--gv-alert)]"
          : readOnlySaves ? "text-[var(--gv-warning)]" : "text-[var(--gv-text-secondary)]"}`}>
          {hint || "程序、参数、内存与存档目录"}
        </span>
        <Win98RightIcon />
      </summary>
      <div className="space-y-2">
        <fieldset className="w98-groupbox">
          <legend>启动程序</legend>
          {children}
        </fieldset>
        {locked ? <p role="status" className="text-[var(--gv-warning)]">需关闭沙盒后修改启动配置。</p>
          : saving && <p role="status" className="text-[var(--gv-text-secondary)]">正在保存启动配置…</p>}
        {error && <p role="alert" className="gv-notice gv-alert">{error}</p>}

        <fieldset disabled={locked || saving} className="w98-groupbox">
          <legend>启动参数、内存配额和本体内存档子目录</legend>
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <label htmlFor={argId} className="font-medium">启动参数</label>
              {launchArgs.length > 0 && (
                <button type="button" className="gv-danger-button" onClick={() => save(() => ({ launchArgs: [] }))}>清空参数</button>
              )}
            </div>
            <p className="text-[var(--gv-text-secondary)]">每次添加一条，参数值中的空格会保留。</p>
            {launchArgs.length > 0 && (
              <ol className="w98-sunken gv-detail-list">
                {launchArgs.map((arg, index) => (
                  <li key={`${index}:${arg}`} className="flex items-center justify-between gap-2">
                    <code className="min-w-0 break-all whitespace-pre-wrap">{arg || "（空参数）"}</code>
                    <button type="button" className="gv-danger-button" aria-label={`删除第 ${index + 1} 条启动参数`}
                      onClick={() => save(() => ({ launchArgs: launchArgs.filter((_, i) => i !== index) }))}>删除</button>
                  </li>
                ))}
              </ol>
            )}
            <form onSubmit={addArgument} className="flex gap-2">
              <input id={argId} className="gv-field flex-1 font-mono" value={argInput} onChange={(e) => setArgInput(e.target.value)} placeholder="例如 -windowed" />
              <button type="submit" className="gv-action gv-action-blue">添加参数</button>
            </form>
            {!hasSandboxWeakeningLaunchArg(launchArgs) && (
              <LaunchArgsWarning networkEnabled={policy.networkMode === "enabled"} launchArgs={[argInput]} />
            )}
          </div>

          <div className="space-y-2 border-t border-[var(--gv-border)] pt-3">
            <label htmlFor={memoryId} className="font-medium">沙盒内存配额 <code className="text-xs text-[var(--gv-text-secondary)]">&lt;MemoryInMB&gt;</code></label>
            <span className="ml-2 text-[var(--gv-text-secondary)]">{memoryMb == null ? "系统默认" : `${memoryMb} MB`}</span>
            <div className="flex flex-wrap gap-1.5">
              {[null, ...MEMORY_PRESETS_MB].map((mb) => (
                <button key={mb ?? "default"} type="button" aria-pressed={memoryMb === mb}
                  onClick={() => save(() => ({ memoryMb: mb }), () => setMemoryInput(""))}
                  className="gv-action px-2.5 text-xs">
                  {mb == null ? "系统默认" : `${mb} MB`}
                </button>
              ))}
            </div>
            <form className="flex gap-2" onSubmit={(e) => {
              e.preventDefault();
              save(() => parseMemoryQuota(memoryInput), () => setMemoryInput(""));
            }}>
              <input id={memoryId} className="gv-field flex-1 font-mono" inputMode="numeric" value={memoryInput}
                onChange={(e) => setMemoryInput(e.target.value)} placeholder="自定义 2048–65536 MB" />
              <button type="submit" disabled={!memoryInput.trim()} className="gv-action gv-action-blue">应用</button>
            </form>
          </div>

          <div className="space-y-2 border-t border-[var(--gv-border)] pt-3">
            <label htmlFor={saveDirId} className="font-medium">本体内存档子目录</label>
            <span className="ml-2 text-[var(--gv-text-secondary)]">{localSaveSubdirs.length}/{MAX_LOCAL_SAVE_SUBDIRS}</span>
            {localSaveSubdirs.length > 0 && (
              <ul className="w98-sunken gv-detail-list">
                {localSaveSubdirs.map((path) => (
                  <li key={path} className="flex items-center justify-between gap-2">
                    <code className="min-w-0 break-all">{path}</code>
                    <button type="button" className="gv-danger-button" aria-label={`移除存档子目录 ${path}`}
                      onClick={() => save(() => ({ localSaveSubdirs: localSaveSubdirs.filter((entry) => entry !== path) }))}>移除</button>
                  </li>
                ))}
              </ul>
            )}
            <form onSubmit={addSaveDir} className="flex gap-2">
              <input id={saveDirId} className="gv-field flex-1 font-mono" value={saveDirInput} onChange={(e) => setSaveDirInput(e.target.value)} placeholder="例如 savedata 或 save/slot" />
              <button type="submit" className="gv-action gv-action-blue" disabled={localSaveSubdirs.length >= MAX_LOCAL_SAVE_SUBDIRS}>新增目录</button>
            </form>
          </div>
        </fieldset>

        {readOnlySaves && (
          <p className="gv-notice gv-warning">
            当前游戏目录已开启只读，沙盒内无法写入这些子目录，快照也不会备份或回滚它们。如需持久保存本体内存档，请关闭游戏本体只读。
          </p>
        )}
      </div>
    </details>
  );
}
