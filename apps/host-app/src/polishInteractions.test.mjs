import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import ts from "typescript";
import { loadRelative, nodes as findAll, textOf } from "../tests/uiHarness.mjs";

const require = createRequire(import.meta.url);
const sourceRoot = dirname(fileURLToPath(import.meta.url));
const preventDefault = () => {};
const flush = () => new Promise(setImmediate);

function deferred() {
  let resolve, reject;
  const promise = new Promise((done, fail) => { resolve = done; reject = fail; });
  return { promise, resolve, reject };
}

// 沿用前端 node:test 的显式重渲染方式，驱动生产组件的事件与异步回执。
function createUi(api = {}) {
  const compiled = new Map();
  const slots = [];
  let cursor, effects;
  const useCell = (init) => {
    const index = cursor++;
    return slots[index] ??= init();
  };
  const changed = (slot, deps) => !slot.deps || deps.some((dep, i) => !Object.is(dep, slot.deps[i]));
  const useEffect = (run, deps) => {
    const slot = useCell(() => ({}));
    if (changed(slot, deps)) effects.push(() => {
      slot.cleanup?.();
      slot.cleanup = run();
      slot.deps = deps;
    });
  };
  const react = {
    useState: (init) => {
      const slot = useCell(() => ({ value: typeof init === "function" ? init() : init }));
      return [slot.value, (next) => { slot.value = typeof next === "function" ? next(slot.value) : next; }];
    },
    useId: () => useCell(() => `field-${cursor}`),
    useRef: (current) => useCell(() => ({ current })),
    useMemo: (compute, deps) => {
      const slot = useCell(() => ({}));
      if (changed(slot, deps)) Object.assign(slot, { value: compute(), deps });
      return slot.value;
    },
    useCallback: (fn, deps) => react.useMemo(() => fn, deps),
    useEffect,
    useLayoutEffect: useEffect,
  };
  function load(path) {
    const file = [path + ".ts", path + ".tsx"].find(existsSync);
    if (compiled.has(file)) return compiled.get(file);
    const exports = {};
    compiled.set(file, exports);
    const { outputText } = ts.transpileModule(readFileSync(file, "utf8"), {
      compilerOptions: { module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, target: ts.ScriptTarget.ES2022 },
    });
    new Function("exports", "require", outputText)(exports, (name) => {
      if (name === "react") return react;
      if (name === "@tauri-apps/api/core") return {};
      if (name.endsWith("/tauriClient")) return { tauriClient: api };
      return name.startsWith(".") ? loadRelative(file, name, load) : require(name);
    });
    return exports;
  }
  const dialog = {
    open: false,
    showModal() { this.open = true; },
    close() { this.open = false; },
    addEventListener() {},
    removeEventListener() {},
  };
  return {
    load: (path) => load(resolve(sourceRoot, path)),
    render(component, props) {
      cursor = 0;
      effects = [];
      const root = component(props);
      const dialogNode = findAll(root, (node) => node.type === "dialog")[0];
      if (dialogNode) dialogNode.ref.current = dialog;
      for (const effect of effects) effect();
      return root;
    },
  };
}

const { confirmedGameEdit, createGameUpdateQueue, mergeRefreshedGames, recordGameWrite } = createUi().load("utils/gameUpdates");
const { snapshotListErrorMessage, snapshotRestoreLocalSaveWarning } = createUi().load("utils/drawerExtras");

test("策略回执同步开关联网的灯色，旧列表刷新保留新值", () => {
  for (const [networkMode, kind, previousKind] of [
    ["enabled", "networkingEnabled", "clean"],
    ["disabled", "clean", "networkingEnabled"],
  ]) {
    const policy = { networkMode };
    const securityStatus = { kind };
    const updated = { gameId: "A", policy, securityStatus };
    const patch = confirmedGameEdit(updated, { policy });
    assert.deepEqual(patch, { policy, securityStatus });
    assert.deepEqual(confirmedGameEdit({ ...updated, title: "新标题" }, { title: "新标题" }), { title: "新标题" });
    const writes = new Map();
    recordGameWrite(writes, "A", patch);
    const old = { gameId: "A", policy: { networkMode: networkMode === "enabled" ? "disabled" : "enabled" }, securityStatus: { kind: previousKind } };
    assert.deepEqual(mergeRefreshedGames([old], [updated], new Map(), writes), [updated]);
  }
});

test("巡检红标优先于普通策略灯色，显式安全回执挡住已过期的红标", () => {
  const policy = { networkMode: "disabled" };
  const securityStatus = { kind: "clean" };
  const current = { gameId: "A", policy, securityStatus };
  const oldRed = { ...current, securityStatus: { kind: "suspiciousAlert", count: 2 } };
  const writes = new Map();
  recordGameWrite(writes, "A", { policy, securityStatus });
  assert.deepEqual(mergeRefreshedGames([oldRed], [current], new Map(), writes), [oldRed]);
  recordGameWrite(writes, "A", { securityStatus });
  assert.deepEqual(mergeRefreshedGames([oldRed], [current], new Map(), writes), [current]);
});

const clean = { kind: "clean" };
const online = { kind: "networkingEnabled" };
const red = { kind: "suspiciousAlert", count: 2 };

for (const [name, networkMode, initial, replyStatus, directStatus] of [
  ["巡检先标红", "enabled", clean, online, red],
  ["粉碎先清红标并恢复断网", "disabled", red, red, clean],
  ["粉碎先清红标并恢复联网", "enabled", red, red, online],
  ["无并发安全更新时开启联网", "enabled", clean, online],
  ["无并发安全更新时关闭联网", "disabled", online, clean],
]) {
  test(`策略回执合并安全状态：${name}`, async () => {
    const reply = deferred();
    const writes = new Map();
    const policy = { networkMode };
    const previousMode = initial.kind === "networkingEnabled" ? "enabled" : "disabled";
    let game = { gameId: "A", policy: { networkMode: previousMode }, securityStatus: initial };
    const updated = { ...game, policy, securityStatus: replyStatus };
    const confirm = (patch) => {
      recordGameWrite(writes, game.gameId, patch);
      game = { ...game, ...patch };
    };
    const queue = createGameUpdateQueue((request) => {
      assert.deepEqual(request, { gameId: "A", policy });
      return reply.promise;
    }, writes);
    const saving = queue("A", () => game, () => ({ policy }), (profile, changes, syncSecurityStatus) => {
      confirm(confirmedGameEdit(profile, changes, syncSecurityStatus));
    });

    await flush();
    if (directStatus) confirm({ securityStatus: directStatus });
    recordGameWrite(writes, "B", { securityStatus: red });
    reply.resolve(updated);
    await saving;
    assert.deepEqual(game, { ...updated, securityStatus: directStatus ?? replyStatus });
  });
}

test("文件夹和压缩包确认入库时锁住整个最终配置，提交失败后解锁", async () => {
  for (const isArchive of [false, true]) {
    const path = isArchive ? "C:\\Fixtures\\Game.zip" : "C:\\Fixtures\\Game";
    const pending = deferred();
    const requests = [];
    const confirm = (request) => { requests.push(request); return pending.promise; };
    const game = { suggestedTitle: "测试游戏", exeCandidates: ["Game.exe", "Other.exe"], detectedRtp: null };
    const ui = createUi();
    const { ImportGameModal } = ui.load("components/ImportGameModal");
    const props = {
      source: { path, generation: 1 }, vaultPath: "C:\\FixtureVault", defaultGpuMode: "autoVgpu",
      recommendedGpuMode: "autoVgpu", onNotify() {}, onOperationBusy() {}, onClose() { assert.fail("提交失败应保留对话框"); },
      onScanFolder: async () => ({ ...game, folderPath: path }),
      onStageIsolatedImport: async () => ({ ...game, sourcePath: path, sourceKind: "archive", stagingId: "fixture" }),
      onConfirmImport: confirm, onFinalizeIsolatedImport: confirm,
    };
    const render = () => ui.render(ImportGameModal, props);
    render();
    await flush();
    const forms = () => findAll(render(), (node) => node.type === "form");
    if (isArchive) await forms()[0].props.onSubmit({ preventDefault });
    const config = () => forms().at(-1);
    const deletion = (root) => findAll(root, (node) => node.props.name === "deleteOriginalSource")[0];
    if (isArchive) deletion(config()).props.onChange({ target: { checked: true } });

    const form = config();
    assert.equal(form.props.children.type, "fieldset");
    assert.equal(form.props.children.props.disabled, false);
    const submitting = form.props.onSubmit({ preventDefault });
    const locked = config();
    const fieldset = locked.props.children;
    assert.equal(fieldset.props.disabled, true);
    const controls = (root) => findAll(root, ({ type }) => ["input", "select", "textarea", "button"].includes(type));
    assert.deepEqual(controls(locked), controls(fieldset));
    assert.match(textOf(fieldset), /正在建立隔离档案/);
    assert.ok(controls(fieldset).some((node) => node.type === "select" && node.props.name === "exeRelativePath"));
    assert.ok(controls(fieldset).some((node) => node.props.name === "networkEnabled"));
    if (isArchive) {
      assert.equal(deletion(fieldset).props.checked, true);
      assert.equal(requests[0].deleteOriginalSource, true);
    } else {
      const choices = controls(fieldset).filter((node) => node.props.className?.includes("gv-choice"));
      assert.deepEqual(choices.map((node) => node.props["aria-pressed"]), [true, false]);
      assert.match(textOf(choices[1]), /原地引用/);
      assert.equal(requests[0].storageMode, "managedInVault");
    }
    await locked.props.onSubmit({ preventDefault });
    assert.equal(requests.length, 1);
    pending.reject(new Error("入库失败"));
    await submitting;
    assert.equal(config().props.children.props.disabled, false);
    assert.match(textOf(render()), /入库失败/);
  }
});

test("回滚确认根据本体存档配置和游戏目录位置生成覆盖提示", () => {
  assert.equal(snapshotRestoreLocalSaveWarning([], "managedInVault"), null);
  assert.equal(snapshotRestoreLocalSaveWarning(undefined, "externalReference"), null);
  const folders = ["Save", "data\\slot"];
  for (const storageKind of ["managedInVault", "externalReference"]) {
    const warning = snapshotRestoreLocalSaveWarning(folders, storageKind);
    assert.match(warning, /「Save」、「data\\slot」.*完整恢复到拍摄时的状态/);
    assert.match(warning, /拍摄时不存在.*移除当前的该目录及其中所有文件/);
    assert.match(warning, storageKind === "externalReference"
      ? /直接改动外部游戏目录（原地引用）/
      : /直接改动保险库托管游戏目录/);
  }
});

test("快照错误摘要支持 Tauri 字符串、Error 和空错误", () => {
  assert.equal(snapshotListErrorMessage(" SQLite 读取失败 "), "SQLite 读取失败");
  assert.equal(snapshotListErrorMessage(new Error("快照数据库不可用")), "快照数据库不可用");
  assert.match(snapshotListErrorMessage(undefined), /请重试/);
});

test("快照列表读取失败可重试，切换游戏后丢弃上一请求的迟到错误", async () => {
  const requests = [];
  const ui = createUi({
    listSnapshots(gameId) {
      const request = { gameId, ...deferred() };
      requests.push(request);
      return request.promise;
    },
    listRuntimePackStatus: async () => [],
  });
  const { GameDetailDrawer } = ui.load("components/GameDetailDrawer");
  const { createDefaultSandboxPolicy } = ui.load("types/models");
  const game = {
    gameId: "A", title: "A", tags: [], exeRelativePath: "Game.exe", storageMode: { kind: "managedInVault" },
    securityStatus: { kind: "clean" }, policy: createDefaultSandboxPolicy(),
  };
  const props = { game, vaultPath: "C:\\FixtureVault", onClose() {}, activeSession: null, launchingGameId: null };
  const render = () => ui.render(GameDetailDrawer, props);
  const retry = (root) => findAll(root, (node) => node.type === "button" && textOf(node) === "重试")[0];
  assert.match(textOf(render()), /正在读取存档快照记录/);
  requests[0].reject("SQLite 读取失败");
  await flush();
  let root = render();
  const failure = findAll(root, (node) => node.props.role === "alert" && textOf(node).includes("SQLite 读取失败"))[0];
  assert.match(textOf(failure), /读取存档快照失败/);
  assert.doesNotMatch(textOf(root), /暂无存档快照|共 0 份/);

  retry(root).props.onClick();
  assert.match(textOf(render()), /正在读取存档快照记录/);
  requests[1].resolve([]);
  await flush();
  root = render();
  assert.match(textOf(root), /暂无存档快照/);
  assert.equal(retry(root), undefined);

  props.activeSession = { sandboxId: "fixture" };
  render();
  props.game = { ...game, gameId: "B", title: "B" };
  render();
  assert.deepEqual(requests.map(({ gameId }) => gameId), ["A", "A", "A", "B"]);
  requests[3].resolve([{ snapshotId: "b-1", fileName: "B.zip", note: "B 的快照", kind: "manual", sizeBytes: 128, createdAt: "2026-12-01" }]);
  await flush();
  requests[2].reject(new Error("上一游戏迟到错误"));
  await flush();
  root = render();
  assert.match(textOf(root), /B 的快照/);
  assert.doesNotMatch(textOf(root), /上一游戏迟到错误|暂无存档快照/);
});

test("回滚成功后快照区可独立重试，抽屉顶层只呈现安全状态刷新失败", async () => {
  for (const [cleanRollback, alertFailure] of [[false, false], [true, false], [false, true]]) {
    const snapshot = { snapshotId: "snap-1", fileName: "Save.zip", note: "第一份快照", kind: "manual", sizeBytes: 128, createdAt: "2026-12-01" };
    let reads = 0;
    let restores = 0;
    let confirmClean;
    const ui = createUi({
      async listSnapshots() {
        if (++reads === 2) throw new Error("快照数据库回读失败");
        return [snapshot];
      },
      listRuntimePackStatus: async () => [],
      async restoreSnapshot(gameId, snapshotId) {
        assert.deepEqual([gameId, snapshotId], ["A", snapshot.snapshotId]);
        restores++;
        return snapshot;
      },
    });
    const { GameDetailDrawer } = ui.load("components/GameDetailDrawer");
    const { createDefaultSandboxPolicy } = ui.load("types/models");
    const game = {
      gameId: "A", title: "A", tags: [], exeRelativePath: "Game.exe",
      storageMode: { kind: "externalReference" },
      securityStatus: cleanRollback ? { kind: "suspiciousAlert", count: 1 } : { kind: "clean" },
      policy: { ...createDefaultSandboxPolicy(), localSaveSubdirs: ["Save"] },
    };
    const props = {
      game, vaultPath: "C:\\FixtureVault", onClose() {},
      onRequestSentinelAction(id, action, drawer) {
        assert.deepEqual([id, action], ["A", "rollback"]);
        confirmClean = () => {
          restores++;
          drawer.onResult({ kind: "success", message: "快照已回滚" });
        };
      },
      activeSession: null, launchingGameId: null,
      async onAlertsChanged() {
        if (alertFailure) throw new Error("安全告警读取失败");
      },
    };
    const render = () => ui.render(GameDetailDrawer, props);
    const button = (root, label) => findAll(root, (node) => node.type === "button" && textOf(node) === label)[0];
    render();
    await flush();
    if (cleanRollback) {
      button(render(), "回滚至上一份干净快照…").props.onClick();
      assert.equal(restores, 0);
      confirmClean();
    } else {
      button(render(), "一键回滚").props.onClick();
      const confirmation = render();
      assert.match(textOf(confirmation), /拍摄时不存在.*移除当前的该目录及其中所有文件/);
      button(confirmation, "确认回滚至此快照").props.onClick();
    }
    await flush();
    const failed = render();
    const errors = (root) => findAll(root, (node) => node.props.role === "alert").map(textOf);
    const listErrors = errors(failed).filter((message) => message.includes("快照数据库回读失败"));
    assert.equal(listErrors.length, 1);
    assert.match(listErrors[0], /读取存档快照失败/);
    assert.equal(restores, 1);
    assert.equal(Boolean(button(failed, "确认回滚至此快照")), false);

    button(failed, "重试").props.onClick();
    await flush();
    const recovered = render();
    assert.match(textOf(recovered), /第一份快照/);
    assert.equal(button(recovered, "重试"), undefined);
    assert.doesNotMatch(textOf(recovered), /快照数据库回读失败|刷新快照或安全状态失败/);
    assert.equal(
      errors(recovered).includes("操作已完成，列表刷新失败，请手动刷新。安全告警读取失败"),
      alertFailure,
    );
  }
});
