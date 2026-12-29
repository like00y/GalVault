import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { build } from "vite";

test("生产 CSP 仅移除图片的临时对象地址，保留书架内联样式和封面来源", () => {
  const config = JSON.parse(readFileSync(new URL("../src-tauri/tauri.conf.json", import.meta.url), "utf8"));
  const directives = config.app.security.csp.split(";").map(rule => rule.trim().split(/\s+/));
  const sources = name => directives.find(([key]) => key === name).slice(1);
  assert.deepEqual(sources("style-src"), ["'self'", "'unsafe-inline'"]);
  assert.deepEqual(sources("img-src"), ["'self'", "asset:", "https://asset.localhost", "http://asset.localhost", "data:"]);
});

test("生产构建的模块图及所有脚本均排除预览样例与已卸载的图标包", async () => {
  // 在内存中构建，不依赖已有的 dist，也不覆盖本地构建产物。
  const graph = new Set();
  const result = await build({
    root: fileURLToPath(new URL("../", import.meta.url)),
    mode: "production", logLevel: "silent", build: { write: false },
    plugins: [{
      name: "check-production-modules",
      generateBundle() {
        for (const id of this.getModuleIds()) graph.add(id);
      },
    }],
  });
  assert.ok([...graph].some(id => /api[\\/]nativeClient\.ts/.test(id)));
  assert.deepEqual([...graph].filter(id => /previewMock|lucide-react/i.test(id)), []);
  const chunks = result.output.filter(item => item.type === "chunk");
  const scripts = chunks.map(chunk => chunk.code).join("\n");
  assert.ok(scripts.includes("preflight_launch_game"));
  for (const marker of ["previewMock", "gv-stella-echo", "gv-mist-manor", "gv-amber-atelier", "gv-abyssal-note",
    "Stella Echoes", "星轨回响", "雾雨馆异闻录", "琥珀工坊与机械庭院", "深海残页", "wsb-preview-patch", "lucide-react"]) {
    assert.ok(!scripts.includes(marker), "生产脚本意外包含 " + marker);
  }
});
