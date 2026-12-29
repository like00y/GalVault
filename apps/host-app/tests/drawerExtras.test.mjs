import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

function loadModule(path, imports = {}) {
  const { outputText } = ts.transpileModule(
    readFileSync(new URL(`../src/${path}.ts`, import.meta.url), "utf8"),
    { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } },
  );
  const exports = {};
  new Function("exports", "require", outputText)(exports, (name) => {
    assert.ok(Object.hasOwn(imports, name), `缺少模块替身：${name}`);
    return imports[name];
  });
  return exports;
}

const { buildExternalSaveRequest, countNotesCharacters, createScreenshotRequests, gameNotesEdit, snapshotZipFileName } = loadModule("utils/drawerExtras");
const { createDrawerScope, createRequestScope, createRequestSequence } = loadModule("utils/interactionGuards");
const { createGameUpdateQueue, guardGameStartupEdit } = loadModule("utils/gameUpdates");
const { vaultStoragePartitions } = loadModule("utils/vaultStorage");
const { describeSandboxConflict } = loadModule("utils/sessionReader");
const { formatRunDiagnostics } = loadModule("utils/runDiagnostics", {
  "../constants/runtimeCatalog": loadModule("constants/runtimeCatalog"),
});

test("相册请求共享同库同游戏的 Promise，跨库独立，完成后释放", async () => {
  const requests = createScreenshotRequests();
  let complete;
  const first = requests.list("C:\\Preview-A", "game-a", () => new Promise((resolve) => { complete = resolve; }));
  const repeated = requests.list("C:\\Preview-A", "game-a", () => assert.fail("同库同游戏只能发一次请求"));
  const other = requests.list("C:\\Preview-B", "game-a", async () => []);
  assert.equal(first, repeated);
  assert.equal(requests.get("C:\\Preview-A", "game-a"), first);
  assert.notEqual(other, first);
  await other;
  assert.equal(requests.get("C:\\Preview-A", "game-a"), first);
  complete([]);
  await first;
  assert.equal(requests.get("C:\\Preview-A", "game-a"), undefined);
});

test("外部存档请求只允许已配置的本体子目录携带 relativePath", () => {
  const source = { kind: "zip", path: "E:\\备份\\全通关.ZIP" };
  const subdir = "save\\data";
  const actual = buildExternalSaveRequest("game-a", source, "localSaveSubdir", subdir, [subdir]);
  assert.deepEqual(actual, {
    gameId: "game-a", sourcePath: source.path, targetSlot: { kind: "localSaveSubdir", relativePath: subdir },
  });
  for (const kind of ["appDataRoaming", "appDataLocal", "appDataLocalLow", "documents", "savedGames"]) {
    assert.deepEqual(
      buildExternalSaveRequest("game-a", { kind: "folder", path: "E:\\存档" }, kind, subdir, [subdir]),
      { gameId: "game-a", sourcePath: "E:\\存档", targetSlot: { kind } },
    );
  }
  assert.throws(() => buildExternalSaveRequest("game-a", source, "localSaveSubdir", "", []), /启动设置/);
  for (const bad of ["", " ", "..\\data", "other"]) {
    assert.throws(() => buildExternalSaveRequest("game-a", source, "localSaveSubdir", bad, [subdir]), /已配置/);
  }
  assert.throws(() => buildExternalSaveRequest("game-a", { kind: "folder", path: "  " }, "documents", "", []), /来源/);
  assert.throws(() => buildExternalSaveRequest("game-a", { kind: "zip", path: "E:\\save.7z" }, "documents", "", []), /标准 .zip/);
  assert.throws(() => buildExternalSaveRequest("game-a", source, "unknown", "", []), /目标槽位/);
  assert.equal(snapshotZipFileName("章节：第一幕"), "章节：第一幕_save.zip");
  assert.equal(snapshotZipFileName('作品:第一幕/测试'), "作品_第一幕_测试_save.zip");
  assert.equal(snapshotZipFileName("..."), "GalVault_save.zip");
});

test("攻略备忘按 Unicode 字符计数且清空串行发送显式 null", async () => {
  const game = { gameId: "game-a", notes: "原备忘" };
  const max = "🎮".repeat(2000);
  assert.equal(countNotesCharacters(max), 2000);
  assert.deepEqual(gameNotesEdit(game.gameId, max)(game), { notes: max });
  assert.throws(() => gameNotesEdit(game.gameId, max + "学"), /2000 字符/);
  assert.deepEqual(gameNotesEdit(game.gameId, "  第一章\n第二章  ")(game), { notes: "  第一章\n第二章  " });
  assert.deepEqual(gameNotesEdit(game.gameId, " \n ")(game), { notes: null });

  let json;
  const update = createGameUpdateQueue(async (request) => {
    json = JSON.stringify(request);
    return { ...game, notes: request.notes };
  });
  await update(game.gameId, () => game, (current) =>
    guardGameStartupEdit(gameNotesEdit(game.gameId, "")(current), true), () => {});
  assert.equal(json, '{"notes":null,"gameId":"game-a"}');
  assert.deepEqual(guardGameStartupEdit({ playStatus: "playing" }, true), { playStatus: "playing" });
});

test("A → B → A 后，旧备忘草稿只能写原游戏，迟到反馈也不能写到新抽屉", async () => {
  const gameA = { gameId: "game-a", notes: "A 原文" };
  const gameB = { gameId: "game-b", notes: "B 原文" };
  const editA = gameNotesEdit(gameA.gameId, "A 草稿");
  assert.throws(() => editA(gameB), /所属的游戏已变更/);
  assert.deepEqual(editA(gameA), { notes: "A 草稿" });

  const scope = createDrawerScope();
  const closeA = scope.open(gameA.gameId);
  const isFirstA = scope.capture(gameA.gameId);
  let complete;
  const response = new Promise((resolve) => { complete = resolve; });
  const visible = [];
  const saveA = response.then((notes) => { if (isFirstA()) visible.push(notes); });
  closeA();
  const closeB = scope.open(gameB.gameId);
  const isB = scope.capture(gameB.gameId);
  closeB();
  const closeReopenedA = scope.open(gameA.gameId);
  complete("A 草稿");
  await saveA;
  assert.deepEqual(visible, []);
  assert.equal(isFirstA(), false);
  assert.equal(isB(), false);
  assert.equal(scope.capture(gameA.gameId)(), true);
  closeReopenedA();
});

test("只将当前 Vault 的单游戏截图直系文件转为 asset URL", (context) => {
  const converted = [];
  const { isVaultScreenshot, resolveScreenshotImageUrl } = loadModule("utils/coverArt", {
    "@tauri-apps/api/core": {
      convertFileSrc(path, protocol) {
        converted.push({ path, protocol });
        return `http://asset.localhost/${encodeURIComponent(path)}`;
      },
    },
  });
  const good = { fileName: "片段 #1.png", filePath: "c:/Archive/Screenshots/game-a/片段 #1.png" };
  const vault = "C:\\Archive\\";
  assert.equal(isVaultScreenshot(good, vault, "game-a"), true);
  assert.equal(resolveScreenshotImageUrl(good, vault, "game-a"), null);
  assert.deepEqual(converted, []);
  const previousWindow = globalThis.window;
  globalThis.window = { __TAURI_INTERNALS__: {} };
  context.after(() => {
    if (previousWindow === undefined) delete globalThis.window;
    else globalThis.window = previousWindow;
  });
  const nativePath = "c:\\Archive\\Screenshots\\game-a\\片段 #1.png";
  assert.equal(resolveScreenshotImageUrl(good, vault, "game-a"), `http://asset.localhost/${encodeURIComponent(nativePath)}`);
  assert.deepEqual(converted, [{ path: nativePath, protocol: "asset" }]);

  for (const candidate of [
    { ...good, filePath: "C:/Archive/Profiles/game-a/Screenshots/片段 #1.png" },
    { ...good, filePath: "C:/Archive/Screenshots/game-b/片段 #1.png" },
    { ...good, filePath: "C:/Archive-other/Screenshots/game-a/片段 #1.png" },
    { ...good, filePath: "C:/Archive/Screenshots/game-a/../片段 #1.png" },
    { ...good, filePath: "C:/Archive/Screenshots/game-a/./片段 #1.png" },
    { ...good, filePath: "C:/Archive/Screenshots/game-a/extra/片段 #1.png" },
    { ...good, filePath: "C:/Archive/Screenshots/game-a/片段 #1.png/" },
    { ...good, fileName: "different.png" },
    { fileName: "archive.svg", filePath: "C:/Archive/Screenshots/game-a/archive.svg" },
    { fileName: "data:img.png", filePath: "C:/Archive/Screenshots/game-a/data:img.png" },
    { fileName: "NUL.png", filePath: "C:/Archive/Screenshots/game-a/NUL.png" },
  ]) {
    assert.equal(resolveScreenshotImageUrl(candidate, vault, "game-a"), null, candidate.filePath);
  }
  assert.equal(resolveScreenshotImageUrl(good, "C:/AnotherVault", "game-a"), null);
  assert.equal(resolveScreenshotImageUrl(good, vault, "../game-a"), null);
  assert.equal(converted.length, 1);
});

test("诊断纯文本涵盖全部回执字段，退出码与耗时零值可见", () => {
  const report = {
    peArch: "x64", exitCode: 0, fontsLoadedCount: 3, leStatus: "fallback_x64",
    registryKeysCaptured: 5, screenshotsSyncedCount: 2,
    runtimeResults: [
      { component: "lavFilters", status: "installed", detail: "已注册解码器", elapsedMs: 8 },
      { component: "localeEmulator", status: "skipped", elapsedMs: 0 },
      { component: "openAlSoft", status: "failed", detail: "文件缺失", elapsedMs: 1 },
    ],
    phaseTimingsMs: { runtimeSetupMs: 9, bridgeSetupMs: 3, registryImportMs: 0, gameRunMs: 40, flushArchiveMs: 5, totalMs: 57 },
  };
  const summary = formatRunDiagnostics(report);
  for (const line of [
    "目标 PE 架构：x64", "主进程退出码：0", "加载字体数：3", "Locale Emulator：目标为 x64，已回退直启",
    "捕获注册表键数：5", "同步截图文件数：2", "已装配（8 毫秒） · 已注册解码器",
    "已跳过（0 毫秒）", "失败（1 毫秒） · 文件缺失", "运行库装配：9 毫秒", "目录桥接：3 毫秒",
    "注册表导入：0 毫秒", "游戏运行：40 毫秒", "刷盘归档：5 毫秒", "总耗时：57 毫秒",
  ]) {
    assert.ok(summary.includes(line), line);
  }
  const sparse = formatRunDiagnostics({ ...report, peArch: undefined, exitCode: undefined, leStatus: undefined, runtimeResults: undefined });
  assert.match(sparse, /PE 架构：未知\n主进程退出码：无记录/);
  assert.match(sparse, /Locale Emulator：无记录/);
  assert.match(sparse, /暂无装配记录/);
});

test("保险库占比使用总字节数，孤立暂存已计入暂存分区", () => {
  const stats = {
    vaultRoot: "C:/VaultA", gamesBytes: 60, profilesBytes: 10, snapshotsBytes: 7, screenshotsBytes: 3, coversBytes: 2,
    runtimePackBytes: 10, stagingBytes: 6, otherBytes: 2, totalBytes: 100, orphanStagingCount: 2, orphanStagingBytes: 5,
  };
  const rows = vaultStoragePartitions(stats);
  assert.deepEqual(rows.map(({ key }) => key), [
    "gamesBytes", "profilesBytes", "snapshotsBytes", "screenshotsBytes", "coversBytes", "runtimePackBytes", "stagingBytes", "otherBytes",
  ]);
  assert.equal(rows.reduce((sum, { bytes }) => sum + bytes, 0), stats.totalBytes);
  assert.ok(Math.abs(rows.reduce((sum, { percent }) => sum + percent, 0) - 100) < 1e-9);
  assert.equal(rows.find(({ key }) => key === "stagingBytes").percent, 6);
  assert.ok(vaultStoragePartitions({ ...stats, totalBytes: 0 }).every(({ percent }) => percent === 0));
});

test("切库、切回同名保险库和重复刷新后，只有最新一代统计回执可用", () => {
  const scope = createRequestScope();
  const sequence = createRequestSequence();
  function beginRead(path) {
    const inVault = scope.capture(path);
    const request = sequence.advance();
    return () => inVault() && sequence.isCurrent(request);
  }
  const disableA = scope.open("C:/VaultA");
  const oldA = beginRead("C:/VaultA");
  disableA();
  assert.equal(oldA(), false);
  const disableB = scope.open("C:/VaultB");
  const oldB = beginRead("C:/VaultB");
  const newB = beginRead("C:/VaultB");
  assert.equal(oldB(), false);
  assert.equal(newB(), true);
  disableB();
  scope.open("C:/VaultA");
  assert.equal(oldA(), false);
  assert.equal(newB(), false);
  assert.equal(beginRead("C:/VaultA")(), true);
});

test("清理与实时存档的忙碌原因覆盖每种沙盒任务和待回收阶段", () => {
  for (const [taskKind, text] of [
    ["game", "游戏会话"], ["isolatedImport", "隔离导入"], ["runtimeExtraction", "运行库拆包"], ["patchGame", "隔离打补丁"],
  ]) {
    assert.ok(describeSandboxConflict({ taskKind, phase: "running" }).includes(text));
    assert.match(describeSandboxConflict({ taskKind, phase: "stopUnconfirmed" }), /待回收/);
  }
  assert.equal(describeSandboxConflict(null), null);
});
