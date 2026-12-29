import type { FormEventHandler, ReactNode } from "react";
import {
  Win98ArchiveIcon, Win98BoxIcon, Win98FolderIcon, Win98MonitorIcon,
  Win98ScanIcon, Win98ShieldIcon, Win98VaultIcon,
} from "../Win98Icons";
import type { IsolatedImportSourceKind } from "../../types/models";

interface ImportSourceFormProps {
  sourcePathInputId: string;
  sourceInput: string;
  detectedPathKind: "folder" | IsolatedImportSourceKind;
  forceArchiveMode: boolean;
  hasScanResult: boolean;
  sourceLocked: boolean;
  isBusy: boolean;
  isScanning: boolean;
  onSourceChange: (path: string) => void;
  onBrowseGameFolder: () => void;
  onBrowseImportPackage: () => void;
  onSubmit: FormEventHandler<HTMLFormElement>;
  children: ReactNode;
}

export function ImportSourceForm({
  sourcePathInputId, sourceInput, detectedPathKind, forceArchiveMode, hasScanResult,
  sourceLocked, isBusy, isScanning, onSourceChange, onBrowseGameFolder,
  onBrowseImportPackage, onSubmit, children,
}: ImportSourceFormProps) {
  return (
    <form onSubmit={onSubmit} className="space-y-2">
      <fieldset className="w98-groupbox">
        <legend>选择游戏来源</legend>
        <label
          htmlFor={sourcePathInputId}
          className="block font-medium text-[var(--gv-text-secondary)]"
        >
          源路径（文件夹、.zip / .7z / .rar / .iso / .tar、分卷或 .exe / .msi 安装程序）
        </label>
        <div className="flex flex-wrap items-center gap-2">
          <input
            id={sourcePathInputId}
            name="sourcePath"
            type="text"
            autoFocus={!hasScanResult}
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            disabled={sourceLocked}
            value={sourceInput}
            onChange={(e) => onSourceChange(e.target.value)}
            placeholder="例如：Game.7z.001 或游戏目录的完整路径"
            className="gv-field w-full font-mono"
          />
          <button
            type="button"
            disabled={isBusy}
            onClick={onBrowseGameFolder}
            className="w98-btn"
          >
            <Win98FolderIcon className="size-4" />
            <span>浏览文件夹…</span>
          </button>
          <button
            type="button"
            disabled={isBusy}
            onClick={onBrowseImportPackage}
            className="w98-btn"
          >
            <Win98ArchiveIcon className="size-4" />
            <span>选择压缩包或安装程序…</span>
          </button>
          {detectedPathKind === "folder" && (
            <button
              type="submit"
              disabled={isBusy}
              className="w98-btn-default ml-auto text-xs"
            >
              <Win98ScanIcon />
              <span>
                {isScanning ? "扫描中..." : hasScanResult ? "重新扫描" : "扫描目录"}
              </span>
            </button>
          )}
        </div>
      </fieldset>

      {detectedPathKind !== "folder" && (
        <fieldset className="w98-groupbox">
          <legend>隔离处理选项</legend>
          {detectedPathKind === "archive" ? (
            <div className="flex items-start gap-2.5">
              <Win98ArchiveIcon className="size-4" />
              <div className="space-y-1 leading-relaxed" role="status">
                <div className="font-semibold">
                  {forceArchiveMode ? "已切换到单文件隔离拆包" : "压缩包或光盘镜像 · 断网沙盒拆包"}
                </div>
                <p className="text-xs text-[var(--gv-text-secondary)]">
                  {forceArchiveMode
                    ? "改后缀包、图种和视频种无需改名，可直接填写密码。提交后将静态探测文件魔数，识别格式后才送入断网沙盒。"
                    : "分卷包（如 .7z.001、.part1.rar、.z01）会自动收集同组分卷。宿主机只读复制，解压在断网沙盒内完成。"}
                </p>
              </div>
            </div>
          ) : (
            <div className="flex items-start gap-2.5">
              <Win98BoxIcon />
              <div className="space-y-1 leading-relaxed">
                <div className="font-semibold">.exe / .msi 安装程序 · 断网沙盒安装</div>
                <p className="text-xs text-[var(--gv-text-secondary)]">
                  沙盒只读挂载安装程序副本。建议装到 <code>C:\GalVault\Game</code>，也可保留默认的 <code>Program Files</code> 目录。
                  完成并退出向导后，沙盒会归拢安装文件并列出候选主程序。
                </p>
              </div>
            </div>
          )}
          {children}
        </fieldset>
      )}
    </form>
  );
}

interface ImportActionFieldsProps {
  inputId: string;
  stagingProgressLabelId: string;
  kind: IsolatedImportSourceKind;
  relay: boolean;
  value: string;
  showPassword: boolean;
  isBusy: boolean;
  isStagingIsolated: boolean;
  onChange: (value: string) => void;
  onTogglePassword: () => void;
}

/** 顶层和内层共用输入控件，切换文件时由弹窗清空本层输入。 */
export function ImportActionFields({
  inputId, stagingProgressLabelId, kind, relay, value, showPassword,
  isBusy, isStagingIsolated, onChange, onTogglePassword,
}: ImportActionFieldsProps) {
  const archive = kind === "archive";
  const submitLabel = archive
    ? relay ? "继续在断网沙盒内解压" : "送入断网沙盒安全拆包"
    : relay ? "在断网沙盒内运行安装向导" : "在断网沙盒中运行安装程序";

  return (
    <>
      <div className="space-y-1.5">
        <label htmlFor={inputId} className="block font-medium text-[var(--gv-text-secondary)]">
          {relay && "本层"}{archive ? "解压密码（可留空）" : "安装器附加参数（可留空，含空格的值请用双引号包裹）"}
        </label>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative flex min-w-0 flex-[1_1_12rem] items-center">
            {archive && <Win98VaultIcon className="absolute left-2" />}
            <input
              key={kind}
              id={inputId}
              name={archive ? "archivePassword" : "installerArgs"}
              type={archive && !showPassword ? "password" : "text"}
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              disabled={isBusy}
              value={value}
              onChange={(e) => onChange(e.target.value)}
              placeholder={archive ? "输入当前压缩包的密码" : '例如 /D="C:\\Program Files\\Game"'}
              className={archive ? "gv-field flex-1 pl-8 font-mono" : "gv-field w-full font-mono"}
            />
            {archive && (
              <button type="button" disabled={isBusy} aria-pressed={showPassword}
                aria-label={showPassword ? "隐藏解压密码" : "显示解压密码"}
                onClick={onTogglePassword} className="gv-action ml-1 px-2">
                {showPassword ? "隐藏" : "显示"}
              </button>
            )}
          </div>
          <button type="submit" disabled={isBusy} className="w98-btn-default text-xs">
            {archive ? <Win98ShieldIcon /> : <Win98MonitorIcon />}
            {isStagingIsolated ? (archive ? "沙盒拆包中…" : "等待沙盒安装…") : submitLabel}
          </button>
        </div>
      </div>

      {/* 隔离拆包 / 安装实时进度展示条 */}
      {isStagingIsolated && (
        <div
          role="status"
          aria-live="polite"
          className="gv-notice gv-info space-y-2"
        >
          <div className="flex items-center justify-between gap-2">
            <span
              id={stagingProgressLabelId}
              className="inline-flex items-center gap-2 font-semibold text-[var(--gv-accent-text)]"
            >
              <Win98ShieldIcon />
              <span>
                {kind === "installer"
                  ? "正在断网沙盒内运行安装向导，宿主机零执行…"
                  : "正在断网沙盒内安全拆解，宿主机零执行…"}
              </span>
            </span>
            <span className="text-xs font-mono text-[var(--gv-text-secondary)]">
              网络禁用 · 输入只读
            </span>
          </div>
          <progress
            aria-labelledby={stagingProgressLabelId}
            className="gv-progress w-full block"
          />
          <p className="text-xs text-[var(--gv-text-secondary)] leading-relaxed">
            {kind === "installer"
              ? "请在弹出的 Windows Sandbox 窗口内完成安装步骤并退出向导，进程树全部结束后将自动回收沙盒并扫描候选主程序。"
              : "正在将源文件纯字节流拷贝至隔离输入仓并调用沙盒内解压组件，拆包完成后将自动销毁临时沙盒。"}
          </p>
        </div>
      )}
    </>
  );
}
