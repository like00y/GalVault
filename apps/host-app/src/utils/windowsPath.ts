/** 仅折叠路径分量，不解析文件系统链接，也不用于替代宿主的路径校验。 */
export function normalizeWindowsPath(rawPath: string): string {
  const path = rawPath.trim().replaceAll("/", "\\");
  if (!path) return "";
  const unc = /^\\{2,}([^\\]+)\\+([^\\]+)/.exec(path);
  const drive = /^[a-z]:/i.exec(path)?.[0] ?? "";
  const rest = path.slice(unc?.[0].length ?? drive.length);
  const rooted = Boolean(unc) || rest.startsWith("\\");
  const parts: string[] = [];
  for (const part of rest.split(/\\+/)) {
    if (!part || part === ".") continue;
    if (part === "..") {
      if (parts.length && parts.at(-1) !== "..") {
        parts.pop();
        continue;
      }
      if (rooted) continue;
    }
    parts.push(part);
  }
  if (unc) return [`\\\\${unc[1]}\\${unc[2]}`, ...parts].join("\\");
  const tail = parts.join("\\");
  return rooted ? drive + "\\" + tail : drive + (tail || ".");
}
