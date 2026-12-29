import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";
import ts from "typescript";

async function loadLogic(path) {
  const { outputText } = ts.transpileModule(
    readFileSync(new URL(`../src/${path}.ts`, import.meta.url), "utf8"),
    { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }
  );
  return import("data:text/javascript," + encodeURIComponent(outputText));
}

const { createRequestSequence, focusShelfGame, shouldHandleShelfKey, shouldHandleShelfItemKey } = await loadLogic("utils/interactionGuards");
const { isGameSession } = await loadLogic("utils/sessionReader");
const {
  confirmedGameEdit, confirmedGameVisuals, createGameUpdateQueue, editGameBasics, editRuntimeModule,
  isGameStartupLocked, mergeRefreshedGames, recordGameWrite,
} = await loadLogic("utils/gameUpdates");
const { rollbackToLatestCleanSnapshot, switchVaultAndReload } = await loadLogic("utils/libraryActions");
const { createDefaultSandboxPolicy } = await loadLogic("types/models");

const deferred = () => {
  let resolve;
  let reject;
  const promise = new Promise((done, fail) => {
    resolve = done;
    reject = fail;
  });
  return { promise, resolve, reject };
};

const game = {
  gameId: "game-a",
  title: "原游戏标题",
  exeRelativePath: "Game.exe",
  policy: createDefaultSandboxPolicy(),
};

test("书架回车绕过交互控件及其子元素、模态层和输入法组合态", () => {
  const key = { key: "Enter", target: null };
  for (const control of [
    "input", "textarea", "select", "button", "a[href]",
    '[contenteditable]:not([contenteditable="false"])', '[role~="button"]',
    '[role~="switch"]', '[role~="checkbox"]', '[role~="menuitem"]', '[role~="tab"]',
  ]) {
    const ancestor = {};
    const child = { closest: (selector) => selector.split(", ").includes(control) ? ancestor : null };
    assert.equal(shouldHandleShelfKey({ ...key, target: child }, false), false, control);
  }
  assert.equal(shouldHandleShelfKey(key, true), false);
  assert.equal(shouldHandleShelfKey({ ...key, isComposing: true }, false), false);
  assert.equal(shouldHandleShelfKey({ ...key, keyCode: 229 }, false), false);
  assert.equal(shouldHandleShelfKey({ ...key, defaultPrevented: true }, false), false);
  assert.equal(shouldHandleShelfKey({ ...key, target: { closest: () => null } }, false), true);
});

test("书架卡片保留自身键盘操作，跳过输入法和卡片内其他控件", () => {
  const item = { hasAttribute: (name) => name === "data-shelf-item" };
  const key = { key: "Enter", target: { closest: () => item } };
  assert.equal(shouldHandleShelfItemKey(key, item), true);
  assert.equal(shouldHandleShelfItemKey({ ...key, isComposing: true }, item), false);
  assert.equal(shouldHandleShelfItemKey({ ...key, target: { closest: () => ({}) } }, item), false);
  assert.equal(shouldHandleShelfKey(key, false), false);
  assert.equal(shouldHandleShelfKey({ ...key, key: "ArrowLeft" }, false), true);
});

test("箭头选择下一张书架卡片时移动焦点，回车目标随之切换", () => {
  let focused;
  const cards = ["game-a", "game-b"].map((id) => ({
    dataset: { shelfItem: id },
    hasAttribute: (name) => name === "data-shelf-item",
    focus() { focused = this; },
  }));
  const root = { querySelectorAll: () => cards };
  cards[0].focus();
  const arrowKey = { key: "ArrowRight", target: { closest: () => focused } };
  assert.equal(shouldHandleShelfKey(arrowKey, false), true);
  focusShelfGame(root, "game-b");
  const enterKey = { key: "Enter", target: { closest: () => focused } };
  assert.equal(shouldHandleShelfItemKey(enterKey, cards[0]), false);
  assert.equal(shouldHandleShelfItemKey(enterKey, cards[1]), true);
});

test("3D 书架滚轮只同步卡片焦点，回车先选择失焦卡片再启动", () => {
  const require = createRequire(import.meta.url);
  const { outputText } = ts.transpileModule(
    readFileSync(new URL("../src/components/Shelf3DStage.tsx", import.meta.url), "utf8"),
    { compilerOptions: { module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, target: ts.ScriptTarget.ES2022 } }
  );
  const shelfModule = { exports: {} };
  const refs = [];
  let cursor = 0;
  const stubs = {
    react: {
      useRef: (initial) => refs[cursor++] ??= { current: initial },
      useState: (initial) => [initial],
      useEffect: () => {},
    },
    "../utils/coverArt": { computeGameBoxVisuals: () => ({ accentColor: "#000000" }) },
    "../utils/interactionGuards": { shouldHandleShelfItemKey },
    "../utils/sessionReader": { isGameSession },
    "./BoxCoverArtwork": { BoxCoverArtwork: () => null },
    "./StatusDot": { StatusDot: () => null },
  };
  new Function("exports", "require", outputText)(shelfModule.exports, (name) => stubs[name] ?? require(name));

  const games = [game, { ...game, gameId: "game-b" }];
  const ownerDocument = { activeElement: null };
  const externalFocus = {};
  const slots = games.map(() => ({ focus() { ownerDocument.activeElement = this; } }));
  const launched = [];
  let selected = 0;
  const findCards = (node) => {
    if (Array.isArray(node)) return node.flatMap(findCards);
    if (node?.props?.["data-shelf-item"]) return [node];
    return node?.props ? findCards(node.props.children) : [];
  };
  const render = () => {
    cursor = 0;
    const root = shelfModule.exports.Shelf3DStage({
      games, coverVersions: new Map(), focusedIndex: selected,
      onSelectIndex: (index) => { selected = index; },
      onLaunchGame: (id) => launched.push(id),
    });
    const cards = findCards(root);
    cards.forEach((card, index) => card.ref(slots[index]));
    return { wheel: root.props.onWheel, cards };
  };
  const scroll = (wheel, deltaY) => wheel({ deltaX: 0, deltaY, currentTarget: { ownerDocument } });
  const enter = (cards, index) => cards[index].props.onKeyDown({
    nativeEvent: { target: { closest: () => slots[index] } },
    currentTarget: slots[index], key: "Enter", preventDefault: () => {},
  });

  slots[0].focus();
  scroll(render().wheel, 52);
  assert.equal(selected, 1);
  assert.equal(ownerDocument.activeElement, slots[1]);
  enter(render().cards, 1);
  assert.deepEqual(launched, ["game-b"]);

  ownerDocument.activeElement = externalFocus;
  scroll(render().wheel, -52);
  assert.equal(selected, 0);
  assert.equal(ownerDocument.activeElement, externalFocus);
  enter(render().cards, 1);
  assert.equal(selected, 1);
  assert.deepEqual(launched, ["game-b"]);
  enter(render().cards, 1);
  assert.deepEqual(launched, ["game-b", "game-b"]);
});

test("只锁定对应游戏的启动期字段，标题可独立保存", () => {
  assert.equal(isGameStartupLocked(game.gameId, game.gameId, null), true);
  assert.equal(isGameStartupLocked(game.gameId, "game-b", null), false);
  for (const phase of ["starting", "running", "stopping", "stopUnconfirmed"]) {
    assert.equal(isGameStartupLocked(game.gameId, null, { gameId: game.gameId, phase }), true);
    assert.equal(isGameStartupLocked(game.gameId, null, { gameId: "game-b", phase }), false);
  }
  assert.equal(isGameStartupLocked(game.gameId, null, null), false);
  assert.deepEqual(editGameBasics(game, "新标题", "另一个.exe", true), { title: "新标题" });
  assert.deepEqual(editGameBasics(game, game.title, "另一个.exe", false), { exeRelativePath: "另一个.exe" });
});

test("同一游戏严格串行提交，用最后成功策略继续处理失败后的其他开关", async () => {
  const first = deferred();
  const thirdStarted = deferred();
  const third = deferred();
  const sent = [];
  let stored = game;
  let confirmed = game;
  const save = createGameUpdateQueue(async (request) => {
    sent.push(request);
    if (sent.length === 1) await first.promise;
    if (sent.length === 2) throw new Error("沙盒会话期间不能修改启动策略");
    if (sent.length === 3) {
      thirdStarted.resolve();
      await third.promise;
    }
    stored = { ...stored, ...request };
    return stored;
  });
  const patch = (edit) => save(game.gameId, () => confirmed,
    ({ policy }) => ({ policy: { ...policy, ...edit(policy) } }),
    (updated) => { confirmed = updated; });
  const gpu = patch(() => ({ gpuMode: "softwareOnly" }));
  const blockedNetwork = patch(() => ({ networkMode: "enabled" }));
  const expectRejected = assert.rejects(blockedNetwork, /沙盒会话期间不能修改启动策略/);
  const autoSnapshot = patch(() => ({ autoSnapshotOnExit: false }));
  const moduleA = patch((policy) => editRuntimeModule(policy, "vcRedistDx9", true));
  const moduleB = patch((policy) => editRuntimeModule(policy, "openAlSoft", true));
  await Promise.resolve();
  assert.equal(sent.length, 1);

  first.resolve();
  await expectRejected;
  await thirdStarted.promise;
  assert.equal(sent.length, 3);
  assert.deepEqual(sent[2].policy, { ...game.policy, gpuMode: "softwareOnly", autoSnapshotOnExit: false });

  third.resolve();
  await Promise.all([gpu, autoSnapshot, moduleA, moduleB]);
  assert.equal(stored.policy.networkMode, "disabled");
  assert.deepEqual(stored.policy.enabledRuntimeModules, ["vcRedistDx9", "openAlSoft"]);
  const locale = { ...stored.policy, enabledRuntimeModules: ["localeEmulator"], useLocaleEmulator: true };
  assert.deepEqual(editRuntimeModule(locale, "localeEmulator", false), {
    enabledRuntimeModules: [], useLocaleEmulator: false,
  });
});

test("已经关闭联网的档案不会被等待告警的旧刷新覆盖，随后改显卡仍保持断网", async () => {
  const alerts = deferred();
  const online = { ...game, policy: { ...game.policy, networkMode: "enabled" } };
  const second = { ...game, gameId: "game-b" };
  let current = [online, second];
  const writes = new Map();
  const observed = new Map(writes);
  const refreshedSecond = { ...second, title: "刷新带回的标题" };
  const refresh = alerts.promise.then(() => {
    current = mergeRefreshedGames([online, refreshedSecond], current, observed, writes);
  });

  const sent = [];
  const save = createGameUpdateQueue(async (request) => {
    sent.push(request.policy);
    return { ...game, policy: request.policy };
  });
  const patch = (change) => save(game.gameId, () => current[0],
    ({ policy }) => ({ policy: { ...policy, ...change } }),
    (updated, changes) => {
      current[0] = updated;
      recordGameWrite(writes, game.gameId, confirmedGameEdit(updated, changes));
    });
  await patch({ networkMode: "disabled" });
  alerts.resolve();
  await refresh;
  assert.equal(current[0].policy.networkMode, "disabled");
  assert.equal(current[1], refreshedSecond);
  await patch({ gpuMode: "softwareOnly" });
  assert.deepEqual(sent.map(({ networkMode, gpuMode }) => [networkMode, gpuMode]), [
    ["disabled", "autoVgpu"], ["disabled", "softwareOnly"],
  ]);
});

test("图标与断网回执只保护更新字段，延迟巡检仍刷新告警和游玩状态", async () => {
  const online = { ...game, policy: { ...game.policy, networkMode: "enabled" }, securityStatus: { kind: "networkingEnabled" } };
  const alertRead = deferred();
  const writes = new Map();
  let current = online;
  const confirm = (patch) => {
    recordGameWrite(writes, game.gameId, patch);
    current = { ...current, ...patch };
  };
  confirm({ title: "刷新前已保存" });
  const observed = new Map(writes);
  const scanned = {
    ...online, title: "后端当前标题", securityStatus: { kind: "suspiciousAlert", count: 1 },
    lastPlayedAt: "2026-11-30T01:00:00Z", totalPlaySeconds: 120,
  };
  const refresh = alertRead.promise.then(() => {
    [current] = mergeRefreshedGames([scanned], [current], observed, writes);
  });
  const policy = { ...online.policy, networkMode: "disabled" };
  const save = createGameUpdateQueue(async () => ({ ...online, policy }));
  await save(game.gameId, () => current, () => ({ policy }),
    (updated, changes) => confirm(confirmedGameEdit(updated, changes)));
  const visuals = { ...online, iconPngBase64: "新图标", themeColorHex: "#112233", detectedRtp: "rpgMakerXp" };
  confirm(confirmedGameVisuals(visuals));
  alertRead.resolve();
  await refresh;
  assert.deepEqual(current, { ...scanned, ...confirmedGameVisuals(visuals), policy });

  confirm(confirmedGameVisuals({ ...visuals, iconPngBase64: null }));
  assert.deepEqual(current, { ...scanned, iconPngBase64: null, themeColorHex: "#112233", detectedRtp: "rpgMakerXp", policy });
});

test("刷新视觉信息和更换主程序都合并新识别的 RTP，并能清空旧结果", () => {
  for (const detectedRtp of ["rpgMakerVxAce", null]) {
    const updated = { ...game, detectedRtp, iconPngBase64: null, themeColorHex: "#123456" };
    assert.deepEqual(confirmedGameVisuals(updated), { detectedRtp, iconPngBase64: null, themeColorHex: "#123456" });
    assert.equal(confirmedGameEdit(updated, { exeRelativePath: "Game.exe" }).detectedRtp, detectedRtp);
  }
});

test("告警安全回滚显式传空快照编号，并保留后端错误", async () => {
  const result = { restoredSnapshot: { snapshotId: "后端选定的干净快照" } };
  assert.equal(await rollbackToLatestCleanSnapshot(async (...args) => {
    assert.deepEqual(args, [game.gameId, null]);
    return result;
  }, game.gameId), result);
  await assert.rejects(rollbackToLatestCleanSnapshot(async () => {
    throw new Error("没有可用的干净快照");
  }, game.gameId), /没有可用的干净快照/);
});

for (const source of ["扫描", "拖放"]) {
  test(`${source}只采纳当前代次，旧响应和旧错误均不覆盖后续目标`, async () => {
    const sequence = createRequestSequence();
    const applied = [];
    const receive = async (request) => {
      const generation = sequence.advance();
      try {
        const path = await request.promise;
        if (sequence.isCurrent(generation)) applied.push(path);
      } catch (err) {
        if (sequence.isCurrent(generation)) applied.push(err.message);
      }
    };
    const slow = deferred();
    const staleError = deferred();
    const latest = deferred();
    const pending = [receive(slow), receive(staleError), receive(latest)];
    latest.resolve("新目标");
    slow.resolve("旧目标");
    staleError.reject(new Error("旧扫描失败"));
    await Promise.all(pending);
    assert.deepEqual(applied, ["新目标"]);

    const invalidated = deferred();
    const pendingInvalidated = receive(invalidated);
    sequence.advance();
    invalidated.resolve("输入更改前的目标");
    await pendingInvalidated;
    assert.deepEqual(applied, ["新目标"]);
  });
}

test("切库失败保留生效路径，只在后端确认后使用返回路径触发重载", async () => {
  let active = { vaultPath: "原保险库", themeMode: "dark" };
  const requested = { ...active, vaultPath: "目标保险库" };
  const reloads = [];
  const reload = async (saved) => {
    active = saved;
    reloads.push(saved.vaultPath);
  };
  const failed = deferred();
  const failure = switchVaultAndReload(requested, () => failed.promise, reload);
  assert.equal(active.vaultPath, "原保险库");
  assert.deepEqual(reloads, []);
  const backendError = new Error("当前保险库路径由环境变量 GALVAULT_VAULT_PATH 固定，无法在运行期切换。");
  failed.reject(backendError);
  await assert.rejects(failure, (error) => error === backendError);
  assert.equal(active.vaultPath, "原保险库");
  assert.deepEqual(reloads, []);

  await switchVaultAndReload(requested, async (next) => {
    assert.equal(next, requested);
    return { ...next, vaultPath: "后端确认的保险库" };
  }, reload);
  assert.equal(active.vaultPath, "后端确认的保险库");
  assert.deepEqual(reloads, ["后端确认的保险库"]);
});
