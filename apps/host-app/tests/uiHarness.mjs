import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const require = createRequire(import.meta.url);
const sourceRoot = fileURLToPath(new URL("../src/", import.meta.url));
const compiled = new Map();
const presentationViews = new WeakSet();
const renderedViews = new WeakMap();

export const flush = () => new Promise(setImmediate);

// 仅展开抽屉和入库弹窗的纯展示组件，带 hook 的组件仍由测试独立挂载。
export function loadRelative(file, name, load) {
  const exports = load(resolve(dirname(file), name));
  if (name.startsWith("./drawer/") || name.startsWith("./import/") || name === "../EngineDetectionBadge" ||
      name.endsWith("/LaunchArgsWarning")) {
    for (const view of Object.values(exports)) {
      if (typeof view === "function") presentationViews.add(view);
    }
  }
  return exports;
}

function childrenOf(node) {
  if (!presentationViews.has(node.type)) return node.props.children;
  if (!renderedViews.has(node)) renderedViews.set(node, node.type(node.props));
  return renderedViews.get(node);
}

export function nodes(root, match) {
  if (Array.isArray(root)) return root.flatMap((child) => nodes(child, match));
  if (!root?.props) return [];
  return [...(match(root) ? [root] : []), ...nodes(childrenOf(root), match)];
}

export function textOf(node) {
  if (Array.isArray(node)) return node.map(textOf).join("");
  if (typeof node === "string" || typeof node === "number") return String(node);
  return node?.props ? textOf(childrenOf(node)) : "";
}

export const component = (root, name) => nodes(root, (node) => node.type?.name === name)[0];
export const button = (root, label) => nodes(root, (node) => node.type === "button" &&
  (node.props["aria-label"] === label || textOf(node) === label))[0];

// 执行生产组件及回调，用显式重渲染推进 hook 状态，无需浏览器或新增依赖。
export function createUi(api, core = {}) {
  let frame;
  const sameDeps = (before, after) => before && after && before.length === after.length &&
    before.every((dep, i) => Object.is(dep, after[i]));
  const cell = (init) => {
    const index = frame.cursor++;
    return frame.slots[index] ??= init();
  };
  const effect = (run, deps, queue) => {
    const slot = cell(() => ({}));
    if (sameDeps(slot.deps, deps)) return;
    frame[queue].push(() => {
      slot.cleanup?.();
      slot.cleanup = run();
      slot.deps = deps;
    });
  };
  const react = {
    useState: (init) => {
      const slot = cell(() => ({ value: typeof init === "function" ? init() : init }));
      return [slot.value, (next) => { slot.value = typeof next === "function" ? next(slot.value) : next; }];
    },
    useRef: (current) => cell(() => ({ current })),
    useId: () => cell(() => "field-" + frame.cursor),
    useMemo: (compute, deps) => {
      const slot = cell(() => ({}));
      if (!sameDeps(slot.deps, deps)) Object.assign(slot, { value: compute(), deps });
      return slot.value;
    },
    useCallback: (fn, deps) => react.useMemo(() => fn, deps),
    useEffect: (run, deps) => effect(run, deps, "effects"),
    useLayoutEffect: (run, deps) => effect(run, deps, "layout"),
  };
  const window = {
    document: { documentElement: { dataset: {} } },
    addEventListener() {}, removeEventListener() {}, setTimeout() {}, clearTimeout() {},
    matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {} }),
  };
  const loaded = new Map();
  const load = (path) => {
    const file = [path + ".ts", path + ".tsx"].find(existsSync);
    if (loaded.has(file)) return loaded.get(file);
    const exports = {};
    loaded.set(file, exports);
    if (!compiled.has(file)) {
      // 同步的 CommonJS 测试加载器模拟 Vite 开发环境，生产分支另用真实构建验证。
      const source = readFileSync(file, "utf8")
        .replaceAll("import.meta.env.DEV", "true")
        .replace('await import("./previewMock")', 'require("./previewMock")');
      const { outputText } = ts.transpileModule(source, {
        compilerOptions: { module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, target: ts.ScriptTarget.ES2022 },
      });
      compiled.set(file, new Function("exports", "require", "window", "document", "setTimeout", outputText));
    }
    compiled.get(file)(exports, (name) => {
      if (name === "react") return react;
      if (name === "@tauri-apps/api/core") return core;
      if (name.startsWith("@tauri-apps/api/")) return {};
      // 未提供替身时执行 tauriClient 自带的内存预览逻辑。
      if (api && name.endsWith("/tauriClient")) return { tauriClient: api, applyThemeModeToDocument() {} };
      return name.startsWith(".") ? loadRelative(file, name, load) : require(name);
    }, window, window.document, window.setTimeout);
    return exports;
  };

  return {
    window,
    read: (path) => load(resolve(sourceRoot, path)),
    mount(render, attach = () => {}) {
      const slots = [];
      return {
        render(props) {
          frame = { slots, cursor: 0, layout: [], effects: [] };
          const root = render(props);
          attach(root);
          for (const job of [...frame.layout, ...frame.effects]) job();
          return root;
        },
        unmount() { for (const slot of slots) slot?.cleanup?.(); },
      };
    },
  };
}

// 运行真实的应用组件及其回调，所有原生交互由可替换的内存实现接收。
export async function openApp(overrides = {}) {
  let settings = { vaultPath: "C:\\Window3-Test-A", themeMode: "dark", shelfViewMode: "list" };
  const api = {
    getAppSettings: async () => settings,
    updateAppSettings: async (next) => { settings = next; return next; },
    getPowerGuardStatus: async () => null,
    getHostGpuStatus: async () => null,
    getActiveSession: async () => null,
    subscribeSessionUpdated: async () => () => {},
    subscribeWindowDragDrop: async () => () => {},
    subscribeRuntimeDownloadProgress: async () => () => {},
    listRuntimePackStatus: async () => [],
    listSecurityAlerts: async () => [],
    listGameScreenshots: async () => [],
    listSnapshots: async () => [],
  };
  const ui = createUi(api);
  const { createDefaultSandboxPolicy } = ui.read("types/models");
  const games = ["A", "B"].map((title) => ({
    gameId: title, title, tags: [], securityStatus: { kind: "clean" }, exeRelativePath: "Game.exe",
    storageMode: { kind: "managedInVault" }, policy: createDefaultSandboxPolicy(),
  }));
  Object.assign(api, { listGames: async () => games }, overrides);
  const app = ui.mount(ui.read("App").App);
  app.render();
  await flush();
  const shelf = () => {
    const { type, props } = component(app.render(), "ShelfListView");
    return type(props);
  };
  const open = (id) => button(shelf(), "配置 " + id).props.onClick();
  const nav = (id) => component(app.render(), "Sidebar").props.onSelectNav(id);
  return { api, ui, app, shelf, open, nav, games };
}

export function mountDrawer(ui, element, queueClose = (dispatch) => dispatch()) {
  let onClose;
  const dialog = {
    open: false,
    showModal() { this.open = true; },
    close() { this.open = false; queueClose(() => onClose?.()); },
    addEventListener(_, callback) { onClose = callback; },
    removeEventListener() { onClose = undefined; },
  };
  const drawer = ui.mount(element.type, (root) => {
    nodes(root, (node) => node.type === "dialog")[0].ref.current = dialog;
  });
  return { ...drawer, root: drawer.render(element.props), close: () => dialog.close() };
}
