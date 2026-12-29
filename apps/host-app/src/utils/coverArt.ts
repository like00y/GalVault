import { convertFileSrc } from "@tauri-apps/api/core";
import type { GameProfile, GameScreenshot } from "../types/models";

/** 校验并规范化十六进制颜色值 */
function sanitizeHexColor(hex: string | null | undefined): string | null {
  if (!hex) return null;
  const trimmed = hex.trim();
  if (/^#[0-9a-fA-F]{6}$/.test(trimmed)) {
    return trimmed;
  }
  if (/^#[0-9a-fA-F]{3}$/.test(trimmed)) {
    const r = trimmed[1];
    const g = trimmed[2];
    const b = trimmed[3];
    return `#${r}${r}${g}${g}${b}${b}`;
  }
  return null;
}

const isTauriRuntime = (): boolean =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

function windowsPathParts(path: string): string[] | null {
  const normalized = path.replaceAll("/", "\\");
  const drive = /^[a-z]:\\/i.test(normalized);
  const unc = normalized.startsWith("\\\\");
  if (!drive && !unc) return null;
  const parts = normalized.slice(drive ? 3 : 2).split("\\");
  if (parts.at(-1) === "") parts.pop();
  if (unc && parts.length < 2) return null;
  if (parts.some((part) => !part || /[<>:"|?*\u0000-\u001f]|[. ]$/.test(part))) return null;
  return [drive ? normalized.slice(0, 2) : "", ...parts];
}

/** 只将当前保险库归档给该游戏的封面交给动态 asset 协议。 */
export function resolveCoverImageUrl(
  rawPath: string | null | undefined,
  vaultPath: string,
  gameId: string,
  version = 0,
): string | null {
  if (!rawPath || /[\\/]$/.test(rawPath) || !isTauriRuntime()) return null;
  const root = windowsPathParts(vaultPath);
  const path = windowsPathParts(rawPath);
  if (!root || !path || path.length !== root.length + 2) return null;
  if (!root.every((part, index) => part.toLowerCase() === path[index].toLowerCase())) return null;
  const [folder, file] = path.slice(-2);
  if (folder.toLowerCase() !== "covers" || !file.startsWith(`${gameId}_`)
    || !/^[a-f\d]{16}\.(png|jpe?g|webp|bmp|gif|ico)$/i.test(file.slice(gameId.length + 1))) return null;
  try {
    const url = convertFileSrc(rawPath.replaceAll("/", "\\"), "asset");
    return version ? `${url}?v=${version}` : url;
  } catch {
    return null;
  }
}

const windowsDeviceName = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;
const screenshotGameId = /^[a-z\d_-]{1,64}$/i;
const foldAsciiCase = (part: string) => part.replace(/[A-Z]/g, (letter) => letter.toLowerCase());

/** 仅接受当前保险库内该游戏的截图直系文件，文件名也须与列表回执相符。 */
export function isVaultScreenshot(
  { filePath, fileName }: Pick<GameScreenshot, "filePath" | "fileName">,
  vaultPath: string,
  gameId: string,
): boolean {
  if (!screenshotGameId.test(gameId) || windowsDeviceName.test(gameId) || /[\\/]$/.test(filePath)) return false;
  const root = windowsPathParts(vaultPath);
  const path = windowsPathParts(filePath);
  if (!root || !path || path.length !== root.length + 3) return false;
  if (!root.every((part, index) => foldAsciiCase(part) === foldAsciiCase(path[index]))) return false;
  const [folder, owner, file] = path.slice(-3);
  return foldAsciiCase(folder) === "screenshots" && foldAsciiCase(owner) === foldAsciiCase(gameId)
    && file === fileName && !windowsDeviceName.test(file) && /\.(png|jpe?g|webp)$/i.test(file);
}

export function resolveScreenshotImageUrl(
  screenshot: Pick<GameScreenshot, "filePath" | "fileName">,
  vaultPath: string,
  gameId: string,
): string | null {
  if (!isTauriRuntime() || !isVaultScreenshot(screenshot, vaultPath, gameId)) return null;
  try {
    return convertFileSrc(screenshot.filePath.replaceAll("/", "\\"), "asset");
  } catch {
    return null;
  }
}

/** 只有原生图标的主色用于纸面染色，缺省时由主题提供底色。 */
export function computeGameBoxVisuals(game: GameProfile) {
  const icon = game.iconPngBase64;
  const iconDataUrl = icon && !icon.startsWith("data:") ? `data:image/png;base64,${icon}` : icon;
  return { iconDataUrl, accentColor: sanitizeHexColor(game.themeColorHex) };
}
