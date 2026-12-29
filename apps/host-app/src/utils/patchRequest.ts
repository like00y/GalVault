import { classifyPatchSourcePath, normalizeImportSourcePath, type ApplyGamePatchRequest } from "../types/models";

export function buildPatchRequest(
  gameId: string, source: string, archivePassword: string, installerArgs: string,
): ApplyGamePatchRequest {
  const patchSourcePath = normalizeImportSourcePath(source);
  const kind = classifyPatchSourcePath(patchSourcePath);
  if (kind === "folder") throw new Error("请选择补丁压缩包、分卷或 .exe / .msi 安装程序。");
  if (/[\u0000-\u001f\u007f-\u009f]/.test(patchSourcePath)) {
    throw new Error("补丁路径不能包含控制字符。");
  }
  const request = { gameId, patchSourcePath, useLocaleEmulator: false } as const;
  if (kind === "archive") {
    if (/["\u0000-\u001f\u007f-\u009f]/.test(archivePassword)) {
      throw new Error("解压密码不能包含双引号或控制字符。");
    }
    return { ...request, archivePassword: archivePassword || null };
  }
  if (/[\u0000-\u0008\u000a-\u001f\u007f-\u009f]/.test(installerArgs)) {
    throw new Error("安装器参数不能包含换行或其他控制字符。");
  }
  // 保留 Windows 命令行原文，由后端解析引号、转义与 MSI 属性。
  return { ...request, installerArgs: installerArgs.trim() ? installerArgs : null };
}
