import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import ts from "typescript";
import { button, createUi, flush, nodes, textOf } from "./uiHarness.mjs";

const require = createRequire(import.meta.url);
function loadSource(path, stubs = {}) {
  const { outputText } = ts.transpileModule(
    readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8"),
    { compilerOptions: { module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, target: ts.ScriptTarget.ES2022 } }
  );
  const exports = {};
  new Function("exports", "require", outputText)(exports, (name) => stubs[name] ?? require(name));
  return exports;
}

const catalog = loadSource("constants/runtimeCatalog.ts");
const { runtimeModuleNeedsPreparation } = catalog;
const rtpIds = ["rpgMakerXpRtp", "rpgMakerVxRtp", "rpgMakerVxAceRtp"];

const icons = loadSource("components/Win98Icons.tsx");
function loadRuntimePackView(tauriClient) {
  return loadSource("components/RuntimePackView.tsx", {
    "../api/tauriClient": { tauriClient },
    "../constants/runtimeCatalog": catalog,
    "../utils/formatters": loadSource("utils/formatters.ts"),
    "./Win98Icons": icons,
    "./NativeModal": { NativeModal: () => null },
  });
}

test("配件箱用真实图标渲染全部 11 项组件及各校验状态", () => {
  const { RuntimePackView } = loadRuntimePackView({});
  const states = ["verified", "unverifiedLocal", "corrupted", "notInstalled", "unknown"];
  const statuses = catalog.RUNTIME_MODULE_CATALOG.map(({ id }, index) => makeStatus(id, states[index % states.length]));
  const markup = renderToStaticMarkup(createElement(RuntimePackView, {
    vaultPath: "测试保险库",
    runtime: { statuses, missingEssentials: [], tasks: { busy: new Map(), progress: {} } },
  }));
  const rows = markup.match(/<article\b[^>]*>[\s\S]*?<\/article>/g);
  assert.equal(rows.length, 11);
  for (const row of rows) {
    assert.match(row, /<svg [^>]*viewBox="0 0 32 32"[^>]*shape-rendering="crispEdges"/);
    assert.match(row, /<span class="gv-badge[^"]*"><svg [^>]*viewBox="0 0 16 16"[^>]*shape-rendering="crispEdges"/);
  }
  const svg = (icon) => renderToStaticMarkup(createElement(icon));
  assert.ok(markup.includes(svg(icons.Win98RuntimeFolderLargeIcon)));
  assert.ok(markup.includes(svg(icons.Win98TrashIcon) + "<span>卸载组件</span>"));
  for (const [icon, label] of [
    [icons.Win98CheckIcon, "已校验"],
    [icons.Win98WarningIcon, "本地来源"],
    [icons.Win98AlertIcon, "校验异常"],
    [icons.Win98EmptyCircleIcon, "未安装"],
    [icons.Win98WarningIcon, "状态待确认"],
  ]) {
    assert.ok(markup.includes(svg(icon) + "<span>" + label), label);
  }
});

test("配件箱为未匹配官方哈希的本地组件显示警告图标和来源", () => {
  const { RuntimePackView } = loadRuntimePackView({});
  const markup = renderToStaticMarkup(createElement(RuntimePackView, {
    vaultPath: "测试保险库",
    runtime: {
      statuses: [{ moduleId: "rpgMakerXpRtp", verificationState: "unverifiedLocal", installed: true, installedBytes: 42 }],
      tasks: { busy: new Map(), progress: {} },
      missingEssentials: [],
    },
  }));
  const warning = renderToStaticMarkup(createElement(icons.Win98WarningIcon));
  assert.ok(markup.includes(`class="gv-badge gv-warning">${warning}<span>本地来源 · 未匹配最新官方哈希</span>`));
});

test("启动面板按校验状态区分四类徽章，本地 RTP 快捷提示不显示已就绪", () => {
  const ui = createUi({});
  const { LaunchPanel } = ui.read("components/drawer/LaunchPanel");
  const cases = [
    ["vcRedistDx9", "verified", true, "已就绪", "gv-ready"],
    ["rpgMakerXpRtp", "unverifiedLocal", true, "本地来源", "gv-warning"],
    ["lavFilters", "corrupted", false, "校验异常", "gv-alert"],
    ["sevenZipCli", "notInstalled", false, "未装配", ""],
  ];
  const root = LaunchPanel({
    game: { detectedRtp: "rpgMakerXp", exeRelativePath: "Game.exe" },
    policy: { enabledRuntimeModules: [] }, auxiliaryExes: [],
    runtimeStatuses: cases.map(([moduleId, verificationState, installed]) => ({ moduleId, verificationState, installed })),
  });
  for (const [id, , , expected, style] of cases) {
    const label = nodes(root, (node) => node.type === "label" &&
      nodes(node, (child) => child.props.name === "runtime-" + id).length > 0)[0];
    const badge = nodes(label, (node) => node.props.className?.includes("gv-badge"))[0];
    assert.equal(textOf(badge), expected);
    assert.equal(badge.props.className.split(" ").find((name) => /^gv-(ready|alert|warning)$/.test(name)) ?? "", style);
  }
  const banner = nodes(root, (node) => node.props.className?.includes("gv-notice") && textOf(node).includes("一键勾选"))[0];
  assert.match(textOf(banner), /本地来源/);
  assert.doesNotMatch(textOf(banner), /已就绪/);
});

test("启动面板只为配件箱收录的 RTP 提供直链下载与离线导入指引", () => {
  const { LaunchPanel } = createUi({}).read("components/drawer/LaunchPanel");
  const panel = (detectedRtp) => LaunchPanel({
    game: { detectedRtp, exeRelativePath: "Game.exe" },
    policy: { enabledRuntimeModules: [] }, auxiliaryExes: [],
    runtimeStatuses: initialStatuses(...rtpIds), onNavigateToRuntimePack() {},
  });
  for (const kind of ["rpgMakerXp", "rpgMakerVx", "rpgMakerVxAce"]) {
    const root = panel(kind);
    assert.match(textOf(root), /建议前往「运行库配件箱」官方直链下载或离线导入对应 RTP 安装包/);
    assert.ok(button(root, "前往运行库配件箱获取 RTP"));
  }
  for (const kind of ["rpgMaker2000", "rpgMaker2003"]) {
    assert.doesNotMatch(textOf(panel(kind)), /官方直链下载|前往运行库配件箱获取 RTP/);
  }
});

test("一键配齐仅含原有六项，三款 RTP 可在预览中按清单直链下载并通过校验", async () => {
  assert.deepEqual(catalog.ESSENTIAL_MODULES, [
    "vcRedistDx9", "lavFilters", "localeEmulator", "notoCjkJpFonts", "openAlSoft", "sevenZipCli",
  ]);
  const { modules } = JSON.parse(readFileSync(new URL("../../../runtime-pack/manifest.json", import.meta.url), "utf8"));
  const ui = createUi();
  ui.window.setTimeout = queueMicrotask;
  const { previewMock } = ui.read("api/previewMock");
  for (const id of rtpIds) {
    const descriptor = catalog.RUNTIME_MODULE_CATALOG.find((entry) => entry.id === id);
    assert.equal(descriptor.category, "rtp");
    assert.equal(descriptor.requiresManualImport, false);
    assert.equal(descriptor.sourceVendor, "Gotcha Gotcha Games 日本官网直链 · 沙盒拆解");
    assert.ok(!catalog.ESSENTIAL_MODULES.includes(id));
    const entry = modules.find((item) => item.moduleId === id);
    const status = await previewMock.downloadRuntimeModule(id);
    assert.equal(status.requiresManualImport, false);
    assert.equal(status.description, descriptor.description);
    assert.equal(status.version, entry.version);
    assert.equal(status.officialSourceUrl, entry.officialPageUrl);
    assert.equal(status.manifestExpectedSha256, entry.expectedSha256);
    assert.equal(status.installedSourceSha256, entry.expectedSha256);
    assert.equal(status.installed, true);
    assert.equal(status.verificationState, "verified");
    assert.deepEqual((await previewMock.listRuntimePackStatus()).find((item) => item.moduleId === id), status);
  }
});

test("一键配齐纳入已校验的单架构 LAV，跳过已配齐的组件", () => {
  const complete = { installed: true, verificationState: "verified" };
  assert.equal(runtimeModuleNeedsPreparation({ ...complete, needsDualArchUpgrade: true }), true);
  assert.equal(runtimeModuleNeedsPreparation({ ...complete, needsDualArchUpgrade: false }), false);
  assert.equal(runtimeModuleNeedsPreparation(complete), false);
  assert.equal(runtimeModuleNeedsPreparation(undefined), true);
  assert.equal(runtimeModuleNeedsPreparation({ installed: false, verificationState: "notInstalled" }), true);
  assert.equal(runtimeModuleNeedsPreparation({ installed: false, verificationState: "corrupted" }), true);
});

test("卸载与回读均失败时显示待确认并跳过一键配齐，直到刷新成功", async () => {
  const id = "vcRedistDx9";
  const other = "lavFilters";
  let readFails = false;
  let installed = true;
  const downloads = [];
  const makeStatus = (moduleId, ready) => ({
    moduleId, installed: ready, verificationState: ready ? "verified" : "notInstalled",
    installedBytes: 0, version: "1.0",
  });
  const tauriClient = {
    listRuntimePackStatus: async () => {
      if (readFails) throw new Error("读取失败");
      return catalog.RUNTIME_MODULE_CATALOG.map(({ id: moduleId }) => makeStatus(
        moduleId, moduleId === id ? installed : moduleId !== other || downloads.includes(other),
      ));
    },
    uninstallRuntimeModule: async () => { throw new Error("卸载失败"); },
    downloadRuntimeModule: async (moduleId) => {
      downloads.push(moduleId);
      return makeStatus(moduleId, true);
    },
  };
  const cells = [];
  let cursor = 0;
  const { useRuntimePack } = loadSource("utils/useRuntimePack.ts", {
    react: {
      useState(initial) {
        const index = cursor++;
        if (!(index in cells)) cells[index] = typeof initial === "function" ? initial() : initial;
        return [cells[index], (value) => { cells[index] = value; }];
      },
      useRef: (initial) => cells[cursor++] ??= { current: initial },
      useCallback: (callback) => callback,
      useEffect: () => {},
    },
    "../api/tauriClient": { tauriClient },
    "../constants/runtimeCatalog": catalog,
    "./runtimeTasks": loadSource("utils/runtimeTasks.ts"),
  });
  const { RuntimePackView } = loadRuntimePackView(tauriClient);
  const render = () => {
    cursor = 0;
    return useRuntimePack("测试保险库", () => 0, () => true, () => {});
  };

  await render().loadStatuses();
  readFails = true;
  assert.equal(await render().runModule(id, "uninstall"), false);
  const unknown = render();
  assert.match(unknown.loadError, /卸载后读取运行库状态失败/);
  assert.equal(unknown.statuses.find((entry) => entry.moduleId === id).verificationState, "unknown");
  const markup = renderToStaticMarkup(createElement(RuntimePackView, { vaultPath: "测试保险库", runtime: unknown }));
  const card = markup.match(/<article\b[^>]*>[\s\S]*?<\/article>/g)
    .find((article) => article.includes(`runtime-module-action-${id}`));
  assert.match(card, /状态待确认（请重试刷新）/);
  assert.doesNotMatch(card, /未安装/);

  await assert.rejects(unknown.loadStatuses(), /读取失败/);
  assert.deepEqual(render().missingEssentials, [other]);
  await render().installEssentials();
  assert.deepEqual(downloads, [other]);
  assert.equal(render().statuses.find((entry) => entry.moduleId === id).verificationState, "unknown");

  readFails = false;
  installed = false;
  await render().loadStatuses();
  assert.deepEqual(render().missingEssentials, [id]);
  await render().installEssentials();
  assert.deepEqual(downloads, [other, id]);
});

const makeStatus = (moduleId, verificationState = "verified") => ({
  moduleId, verificationState, installed: ["verified", "unverifiedLocal"].includes(verificationState), installedBytes: 0,
});
const initialStatuses = (...missing) => catalog.RUNTIME_MODULE_CATALOG.map(({ id }) =>
  makeStatus(id, missing.includes(id) ? "notInstalled" : "verified")
);

function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}

function mountRuntime(api, canStart = () => true) {
  const notifications = [];
  const ui = createUi({ subscribeRuntimeDownloadProgress: async () => () => {}, ...api });
  const { useRuntimePack } = ui.read("utils/useRuntimePack");
  const generation = () => 0;
  const notify = (kind, message) => notifications.push({ kind, message });
  const hook = ui.mount(() => useRuntimePack("测试保险库", generation, canStart, notify));
  const view = ui.mount(ui.read("components/RuntimePackView").RuntimePackView);
  return {
    render: () => hook.render(),
    show: (runtime = hook.render()) => view.render({ vaultPath: "测试保险库", runtime }),
    notifications,
  };
}

const moduleActions = (root, id) => nodes(root, (node) => node.props["data-slot"] === "runtime-module-action-" + id)[0];
const openModal = (root) => nodes(root, (node) => node.type?.name === "NativeModal" && node.props.open)[0];
const sourceInput = (root) => nodes(root, (node) => node.props.name === "localRuntimeSourcePath")[0];

test("批量失败后单项校验成功，顶部保留两条提示，重试批次只清除批量提示", async () => {
  const { render, show } = mountRuntime({
    listRuntimePackStatus: async () => initialStatuses("lavFilters"),
    downloadRuntimeModule: async () => { throw new Error("下载失败"); },
    verifyRuntimeModule: async (id) => makeStatus(id),
  });
  await render().loadStatuses();
  await render().installEssentials();
  const { batchNotice } = render().tasks;
  assert.match(batchNotice.message, /LAV Filters.*下载失败/);
  await render().runModule("dotNetXna", "verify");
  const { notice } = render().tasks;
  assert.equal(notice.kind, "success");
  assert.equal(render().tasks.batchNotice, batchNotice);
  const top = nodes(show(), (node) => node.type === "section")[0];
  for (const item of [batchNotice, notice]) {
    assert.equal(nodes(top, (node) => node.props.role && textOf(node) === item.message).length, 1);
  }
  const retry = render().installEssentials();
  assert.equal(render().tasks.batchNotice, null);
  assert.equal(render().tasks.notice, notice);
  await retry;
  assert.equal(render().tasks.notice, notice);
});

test("导入和卸载弹窗保留目标错误，其他组件校验与批量汇总都不能清除", async () => {
  const id = "dotNetXna";
  for (const action of ["import", "uninstall"]) {
    const { render, show } = mountRuntime({
      listRuntimePackStatus: async () => initialStatuses("lavFilters"),
      importLocalRuntimePackage: async () => { throw new Error("导入包错误"); },
      uninstallRuntimeModule: async () => { throw new Error("卸载被占用"); },
      verifyRuntimeModule: async (id) => makeStatus(id),
      downloadRuntimeModule: async () => { throw new Error("该批失败"); },
    });
    await render().loadStatuses();
    const importing = action === "import";
    button(moduleActions(show(), id), importing ? "离线导入" : "卸载组件").props.onClick();
    if (importing) {
      sourceInput(show()).props.onChange({ target: { value: "C:\\Test\\local.zip" } });
      await nodes(show(), (node) => node.type === "form")[0].props.onSubmit({ preventDefault() {} });
    } else {
      button(openModal(show()), "确认卸载").props.onClick();
      await flush();
    }
    const error = render().tasks.moduleNotices[id];
    assert.match(error.message, importing ? /导入包错误/ : /卸载被占用/);
    const modalError = () => textOf(nodes(openModal(show()), (node) => node.props.role === "alert")[0]);
    assert.equal(modalError(), error.message);
    await render().installEssentials();
    assert.equal(render().tasks.notice, error);
    assert.equal(modalError(), error.message);
    await render().runModule("openAlSoft", "verify");
    assert.equal(render().tasks.notice.kind, "success");
    assert.equal(modalError(), error.message);
    const retry = render().runModule(id, action);
    assert.equal(render().tasks.moduleNotices[id], undefined);
    assert.equal(render().tasks.moduleNotices.openAlSoft.kind, "success");
    await retry;
  }
});

test("三款 RTP 卡片同时提供两种获取方式，直链下载占用沙盒直至官方包拆解完成", async () => {
  for (const id of rtpIds) {
    const result = deferred();
    let emit;
    const { render, show } = mountRuntime({
      listRuntimePackStatus: async () => initialStatuses(...rtpIds),
      subscribeRuntimeDownloadProgress: async (handler) => { emit = handler; return () => {}; },
      downloadRuntimeModule: async (moduleId) => {
        await result.promise;
        return makeStatus(moduleId);
      },
    });
    await render().loadStatuses();
    assert.deepEqual(render().missingEssentials, []);
    const root = show();
    assert.match(textOf(root), /历代老版 RPG Maker 标准素材库（日本官网直链 · 断网沙盒拆解）/);
    const card = nodes(root, (node) => node.type === "article" && moduleActions(node, id))[0];
    const notice = nodes(card, (node) => node.props.className?.includes("gv-notice gv-info"))[0];
    assert.match(textOf(notice), /闭源素材.*官方许可.*仅用于游玩 RPG Maker 游戏/);
    assert.match(textOf(notice), /日本官网直链.*断网沙盒内拆解.*离线导入本地官方包/);
    assert.equal(button(card, "离线导入").props.disabled, false);
    const download = button(card, "官方直链下载");
    assert.equal(download.props.disabled, false);
    download.props.onClick();
    assert.equal(render().tasks.sandboxBusy, true);
    emit({ moduleId: id, phase: "extracting", percent: 92, downloadedBytes: 64, totalBytes: 64 });
    const panel = nodes(show(), (node) => node.props["data-slot"] === "runtime-module-progress-" + id)[0];
    assert.match(textOf(panel), /正在断网沙盒内静默拆解官方 RTP 安装包，可能需要数分钟，请勿强行退出。/);
    assert.equal(render().tasks.sandboxBusy, true);
    result.resolve();
    await flush();
    assert.equal(render().tasks.sandboxBusy, false);
    const actions = moduleActions(show(), id);
    assert.equal(button(actions, "重新获取覆盖").props.disabled, false);
    assert.equal(button(actions, "离线导入").props.disabled, false);
  }
});

test("离线导入期间锁定路径与沙盒，RTP 各格式提示本地包，微软保留离线验签提示", async () => {
  const packages = rtpIds.flatMap((id) => ["rtp.zip", "Setup.exe", "Setup.msi"].map((file) => [id, file]));
  for (const [id, file] of [...packages, ["vcRedistDx9", "setup.exe"]]) {
    const result = deferred();
    const { render, show } = mountRuntime({
      listRuntimePackStatus: async () => initialStatuses(id),
      importLocalRuntimePackage: async () => result.promise,
    });
    await render().loadStatuses();
    const microsoft = id === "vcRedistDx9";
    button(moduleActions(show(), id), "离线导入").props.onClick();
    const dialog = openModal(show());
    const input = sourceInput(dialog);
    assert.equal(input.props.disabled, false);
    if (!microsoft) {
      assert.match(textOf(dialog), /支持官方 \.zip 归档或 \.exe \/ \.msi 安装程序.*一次性断网沙盒内隔离拆解并剔除可执行残留/);
      assert.match(textOf(dialog), /命中官方哈希.*已校验.*其他官方替代包.*本地来源/);
      assert.match(input.props.placeholder, /vxace_rtp100\.zip 或官方 Setup\.exe \/ \.msi 路径/);
    }
    const path = "C:\\Test\\" + file;
    input.props.onChange({ target: { value: path } });
    const pending = nodes(show(), (node) => node.type === "form")[0].props.onSubmit({ preventDefault() {} });
    assert.equal(render().tasks.sandboxBusy, true);
    const modal = openModal(show());
    assert.equal(sourceInput(modal).props.disabled, true);
    assert.equal(sourceInput(modal).props.value, path);
    const hint = nodes(modal, (node) => node.props.role === "status")[0];
    assert.equal(textOf(hint), microsoft
      ? "正在断网沙盒内静默提取官方 DLL，微软安装包离线验签通常需数分钟，请勿强行退出。"
      : "正在断网沙盒内静默拆解本地 RTP 安装包，可能需要数分钟，请勿强行退出。");
    const bar = nodes(hint, (node) => node.type === "progress")[0];
    assert.match(bar.props.className, /\bgv-progress-extracting\b/);
    assert.equal(bar.props.value, undefined);
    result.resolve(makeStatus(id));
    await pending;
    assert.equal(render().tasks.sandboxBusy, false);
    assert.equal(openModal(show()), undefined);
  }
});

test("VC++ 和 7-Zip 导入 ZIP 也占用沙盒，普通 ZIP 不占用，失败后均释放", async () => {
  for (const id of ["vcRedistDx9", "sevenZipCli", "lavFilters"]) {
    const { render } = mountRuntime({
      importLocalRuntimePackage: async () => { throw new Error("哈希不匹配"); },
    });
    const pending = render().runModule(id, "import", "C:\\Test\\local.zip");
    assert.equal(render().tasks.sandboxBusy, id !== "lavFilters");
    assert.equal(await pending, false);
    assert.equal(render().tasks.sandboxBusy, false);
  }
});

test("批量刷新与卸载回读交叠，两种返回顺序都只让卸载更新目标组件", async () => {
  for (const batchFirst of [true, false]) {
    const batchRead = deferred();
    const uninstallRead = deferred();
    const reads = [initialStatuses("lavFilters"), batchRead.promise, uninstallRead.promise];
    const { render } = mountRuntime({
      listRuntimePackStatus: async () => reads.shift(),
      downloadRuntimeModule: async (id) => makeStatus(id),
      uninstallRuntimeModule: async (id) => makeStatus(id, "notInstalled"),
    });
    await render().loadStatuses();
    const batch = render().installEssentials();
    await flush();
    assert.equal(reads.length, 1);
    const uninstall = render().runModule("openAlSoft", "uninstall");
    await flush();
    assert.equal(reads.length, 0);
    const finishBatch = async () => {
      batchRead.resolve(initialStatuses());
      await batch;
    };
    const finishUninstall = async () => {
      // 卸载列表里的 LAV 仍是旧值，不能用它覆盖批次结果。
      uninstallRead.resolve(initialStatuses("openAlSoft", "lavFilters"));
      assert.equal(await uninstall, true);
    };
    if (batchFirst) {
      await finishBatch();
      await finishUninstall();
    } else {
      await finishUninstall();
      await finishBatch();
    }
    assert.deepEqual(render().missingEssentials, ["openAlSoft"]);
    assert.equal(render().statuses.find((s) => s.moduleId === "openAlSoft").verificationState, "notInstalled");
  }
});

test("下载已校验但最终回读异常时逐项撤回成功计数并列明原因", async () => {
  const queue = ["lavFilters", "localeEmulator", "openAlSoft", "sevenZipCli"];
  const final = initialStatuses("sevenZipCli");
  final.find((s) => s.moduleId === "lavFilters").needsDualArchUpgrade = true;
  Object.assign(final.find((s) => s.moduleId === "openAlSoft"), makeStatus("openAlSoft", "corrupted"));
  const reads = [initialStatuses(...queue), final];
  const { render, notifications } = mountRuntime({
    listRuntimePackStatus: async () => reads.shift(),
    downloadRuntimeModule: async (id) => makeStatus(id),
  });
  await render().loadStatuses();
  await render().installEssentials();
  const { tasks, missingEssentials } = render();
  assert.deepEqual(missingEssentials, ["lavFilters", "openAlSoft", "sevenZipCli"]);
  assert.equal(tasks.batchNotice.kind, "error");
  assert.match(tasks.batchNotice.message, /成功 1 项，失败 3 项/);
  assert.match(tasks.batchNotice.message, /OpenAL Soft.*最终状态复核异常.*完整性校验异常/);
  assert.match(tasks.batchNotice.message, /LAV Filters.*最终状态复核异常.*双架构/);
  assert.match(tasks.batchNotice.message, /7-Zip.*最终状态复核异常.*未安装/);
  assert.deepEqual(notifications, [tasks.batchNotice]);
});

test("主按钮按待补齐、待确认、本地未校验和六项全通过区分核心环境", async () => {
  const ready = initialStatuses();
  const local = ready.map((s) => s.moduleId === "lavFilters" ? makeStatus(s.moduleId, "unverifiedLocal") : s);
  const reads = [initialStatuses("localeEmulator"), local, null, ready];
  const { render, show } = mountRuntime({
    listRuntimePackStatus: async () => {
      const next = reads.shift();
      if (!next) throw new Error("回读失败");
      return next;
    },
    uninstallRuntimeModule: async (id) => makeStatus(id, "notInstalled"),
  });
  const check = (label, disabled) => {
    const root = show(render());
    assert.equal(button(root, label).props.disabled, disabled);
    if (label !== "常用核心环境已全部配齐") assert.doesNotMatch(textOf(root), /常用核心环境已全部配齐/);
  };
  await render().loadStatuses();
  check("一键配齐常用核心环境（待补齐 1 项）", false);
  await render().loadStatuses();
  check("常用核心环境已安装（含本地未校验项）", true);
  await render().runModule("openAlSoft", "uninstall");
  assert.deepEqual(render().missingEssentials, []);
  check("核心环境状态待确认（请先刷新）", true);
  await render().loadStatuses();
  check("常用核心环境已全部配齐", true);
});

test("一键配齐遇下载和校验失败仍继续，清理进度并在顶部逐项报告原因", async () => {
  const queue = ["localeEmulator", "openAlSoft", "sevenZipCli"];
  const statuses = initialStatuses(...queue);
  const calls = [];
  const progress = [];
  let emit;
  const { render, show, notifications } = mountRuntime({
    subscribeRuntimeDownloadProgress: async (handler) => { emit = handler; return () => {}; },
    listRuntimePackStatus: async () => {
      calls.push("刷新");
      return [...statuses];
    },
    downloadRuntimeModule: async (id) => {
      calls.push(id);
      if (id === "sevenZipCli") emit({ moduleId: "localeEmulator", phase: "completed", percent: 100 });
      progress.push(Object.keys(render().tasks.progress));
      if (id === "localeEmulator") throw new Error("官方包 SHA-256 校验失败");
      const next = makeStatus(id, id === "openAlSoft" ? "corrupted" : "verified");
      statuses[statuses.findIndex((entry) => entry.moduleId === id)] = next;
      return next;
    },
  });
  await render().loadStatuses();
  await render().installEssentials();
  const runtime = render();
  assert.deepEqual(calls, ["刷新", ...queue, "刷新"]);
  assert.deepEqual(progress, queue.map((id) => [id]));
  assert.deepEqual(runtime.tasks.progress, {});
  assert.equal(runtime.tasks.busy.size, 0);
  assert.equal(runtime.tasks.sandboxBusy, false);
  assert.deepEqual(runtime.missingEssentials, ["localeEmulator", "openAlSoft"]);
  assert.equal(runtime.statuses.find((entry) => entry.moduleId === "openAlSoft").verificationState, "corrupted");
  const { batchNotice: notice } = runtime.tasks;
  assert.equal(runtime.tasks.notice, null);
  assert.equal(notice.kind, "error");
  assert.match(notice.message, /成功 1 项，失败 2 项/);
  assert.match(notice.message, /Locale Emulator.*官方包 SHA-256 校验失败/);
  assert.match(notice.message, /OpenAL Soft.*完整性校验异常/);
  assert.deepEqual(notifications, [notice]);
  const top = nodes(show(runtime), (node) => node.type === "section")[0];
  const banner = nodes(top, (node) => node.props.role === "alert" && textOf(node) === notice.message)[0];
  assert.match(banner.props.className, /gv-notice gv-alert/);
  assert.match(banner.props.className, /whitespace-pre-line/);
});

test("一键配齐全部成功后回读列表，保留读取期间其他组件刚确认的状态", async () => {
  let reads = 0;
  let finishRead;
  const refresh = new Promise((resolve) => { finishRead = resolve; });
  const { render, notifications } = mountRuntime({
    listRuntimePackStatus: async () => ++reads === 1 ? initialStatuses("lavFilters", "sevenZipCli") : refresh,
    downloadRuntimeModule: async (id) => makeStatus(id),
    verifyRuntimeModule: async (id) => makeStatus(id, "corrupted"),
  });
  await render().loadStatuses();
  const batch = render().installEssentials();
  await flush();
  assert.equal(reads, 2);
  assert.equal(notifications.length, 0);
  await render().runModule("dotNetXna", "verify");
  const next = initialStatuses();
  next.find((entry) => entry.moduleId === "lavFilters").version = "已回读";
  finishRead(next);
  await batch;
  const { tasks, statuses, missingEssentials } = render();
  assert.deepEqual(missingEssentials, []);
  assert.equal(statuses.find((entry) => entry.moduleId === "lavFilters").version, "已回读");
  assert.equal(statuses.find((entry) => entry.moduleId === "dotNetXna").verificationState, "corrupted");
  assert.equal(tasks.notice.kind, "error");
  assert.equal(tasks.notice.moduleId, "dotNetXna");
  assert.equal(tasks.batchNotice.kind, "success");
  assert.match(tasks.batchNotice.message, /已配齐 2 项/);
  assert.deepEqual(notifications.at(-1), tasks.batchNotice);
});

test("一键配齐中途禁止新任务时停止后续项，刷新失败仍保留已确认结果", async () => {
  let allowed = true;
  let reads = 0;
  const calls = [];
  const { render } = mountRuntime({
    listRuntimePackStatus: async () => {
      if (++reads > 1) throw new Error("回读失败");
      return initialStatuses("vcRedistDx9", "localeEmulator", "sevenZipCli");
    },
    downloadRuntimeModule: async (id) => {
      calls.push(id);
      allowed = false;
      return makeStatus(id);
    },
  }, () => allowed);
  await render().loadStatuses();
  await render().installEssentials();
  assert.deepEqual(calls, ["vcRedistDx9"]);
  assert.equal(reads, 2);
  const { tasks, missingEssentials } = render();
  assert.deepEqual(missingEssentials, ["localeEmulator", "sevenZipCli"]);
  assert.equal(tasks.batchNotice.kind, "error");
  assert.match(tasks.batchNotice.message, /成功 1 项，失败 0 项。\n.*2 项未执行/);
  assert.equal(tasks.sandboxBusy, false);
});

test("切库重置后，旧批次的迟到回读不能覆盖新库或发出通知", async () => {
  let reads = 0;
  let finishRead;
  const refresh = new Promise((resolve) => { finishRead = resolve; });
  const { render, notifications } = mountRuntime({
    listRuntimePackStatus: async () => ++reads === 2 ? refresh : initialStatuses("localeEmulator"),
    downloadRuntimeModule: async (id) => makeStatus(id),
  });
  await render().loadStatuses();
  const batch = render().installEssentials();
  await flush();
  assert.equal(reads, 2);
  render().reset();
  await render().loadStatuses();
  finishRead(initialStatuses());
  await batch;
  assert.deepEqual(render().missingEssentials, ["localeEmulator"]);
  assert.equal(render().tasks.batchNotice, null);
  assert.equal(render().tasks.notice, null);
  assert.deepEqual(notifications, []);
});

const css = readFileSync(new URL("../src/styles/index.css", import.meta.url), "utf8");

test("仅拆解阶段显示柔和动效，微软和其他断网安装器分别提示等待", () => {
  const { show } = mountRuntime({});
  const panel = (moduleId, phase = "extracting") => {
    const event = { moduleId, phase, percent: 92, downloadedBytes: 64, totalBytes: 64 };
    const root = show({
      statuses: [], missingEssentials: [],
      tasks: { busy: new Map(), progress: { [moduleId]: event } },
    });
    return nodes(root, (node) => node.props["data-slot"] === "runtime-module-progress-" + moduleId)[0];
  };
  const microsoft = panel("vcRedistDx9");
  const bar = nodes(microsoft, (node) => node.type === "progress")[0];
  assert.equal(bar.props.value, 92);
  assert.match(bar.props.className, /\bgv-progress-extracting\b/);
  assert.match(textOf(microsoft), /断网沙盒.*官方 DLL.*微软安装包离线验签.*数分钟.*请勿强行退出/);
  assert.match(textOf(panel("sevenZipCli")), /断网沙盒.*拆解官方安装包.*数分钟.*请勿强行退出/);
  assert.doesNotMatch(textOf(panel("localeEmulator")), /断网沙盒/);
  const verifying = panel("vcRedistDx9", "verifying");
  assert.doesNotMatch(textOf(verifying), /离线验签/);
  assert.doesNotMatch(nodes(verifying, (node) => node.type === "progress")[0].props.className, /gv-progress-extracting/);
  assert.match(css, /\.gv-progress-extracting\s*\{\s*animation:\s*gv-progress-breathe/);
  assert.match(css, /@media\s*\(prefers-reduced-motion:\s*reduce\)[\s\S]*?\.gv-progress-extracting[^{]*\{\s*animation:\s*none/);
});

test("仅解压密码框用两条独立规则隐藏 WebView2 显示和清除按钮", () => {
  assert.match(css, /^input\[name="archivePassword"\]::-ms-reveal\s*\{\s*display:\s*none;\s*\}/m);
  assert.match(css, /^input\[name="archivePassword"\]::-ms-clear\s*\{\s*display:\s*none;\s*\}/m);
  assert.equal(css.match(/::-ms-(?:reveal|clear)/g).length, 2);
});
