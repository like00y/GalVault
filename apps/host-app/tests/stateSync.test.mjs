import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

async function loadLogic(path) {
  const { outputText } = ts.transpileModule(
    readFileSync(new URL(`../src/${path}.ts`, import.meta.url), "utf8"),
    { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }
  );
  const source = outputText.replace('"@tauri-apps/api/core"', JSON.stringify(import.meta.resolve("@tauri-apps/api/core")));
  return import("data:text/javascript," + encodeURIComponent(source));
}

const { createSessionReader } = await loadLogic("utils/sessionReader");
const { createRuntimeTasks, uninstallRuntimeWithRefresh } = await loadLogic("utils/runtimeTasks");
const { createDrawerScope } = await loadLogic("utils/interactionGuards");
const { describeIsolatedImport, discardImportStaging, loadInitialAppData, scanSentinelAndRefresh } = await loadLogic("utils/libraryActions");
const { classifyImportSourcePath, normalizeImportSourcePath } = await loadLogic("types/models");
const { resolveCoverImageUrl } = await loadLogic("utils/coverArt");

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((done, fail) => {
    resolve = done;
    reject = fail;
  });
  return { promise, resolve, reject };
}

test("重复轮询共用在途请求，换代后等旧请求落地并丢弃其响应", async () => {
  const old = deferred();
  const fresh = deferred();
  const startedFresh = deferred();
  let calls = 0;
  const reader = createSessionReader(() => {
    calls++;
    if (calls === 1) return old.promise;
    startedFresh.resolve();
    return fresh.promise;
  });
  const applied = [];
  const refresh = () => reader.refresh(() => true, (session) => applied.push(session));
  const first = refresh();
  const repeated = refresh();
  await Promise.resolve();
  assert.equal(calls, 1);
  reader.invalidate();
  const superseded = refresh();
  reader.invalidate();
  const newVault = refresh();
  await Promise.resolve();
  assert.equal(calls, 1);
  old.resolve("旧库会话");
  await startedFresh.promise;
  assert.equal(calls, 2);
  assert.deepEqual(applied, []);
  fresh.resolve("新库会话");
  await Promise.all([first, repeated, superseded, newVault]);
  assert.deepEqual(applied, ["新库会话"]);
});

test("轮询清理后丢弃迟到结果和错误，在途锁仍可释放", async () => {
  const pending = deferred();
  let active = true;
  const reader = createSessionReader(() => active ? pending.promise : Promise.resolve(null));
  const read = reader.refresh(() => active, () => assert.fail("轮询已清理"));
  await Promise.resolve();
  active = false;
  pending.reject(new Error("旧轮询失败"));
  await read;
  await reader.refresh(() => true, (session) => assert.equal(session, null));
});

test("运行库任务在跨视图期间保留批次、进度、占用和完成提示", () => {
  let appState;
  const tasks = createRuntimeTasks((state) => { appState = state; });
  const batch = tasks.begin(["lavFilters", "openAlSoft"], "等待一键配齐…", true);
  batch.setBatchProgress("正在配齐 1/2");
  batch.seedDownload("lavFilters");
  const event = { moduleId: "lavFilters", phase: "downloading", percent: 65 };
  tasks.progress(event);
  assert.equal(tasks.begin(["lavFilters"], "卸载中"), undefined);
  assert.equal(tasks.begin(["openAlSoft"], "导入中"), undefined);
  assert.equal(tasks.begin(["sevenZipCli"], "再次一键配齐", true), undefined);
  const viewAfterRemount = tasks.current();
  assert.equal(viewAfterRemount, appState);
  assert.equal(viewAfterRemount.batchProgress, "正在配齐 1/2");
  assert.equal(viewAfterRemount.progress.lavFilters, event);
  assert.deepEqual([...viewAfterRemount.busy.keys()], ["lavFilters", "openAlSoft"]);
  batch.finish({ kind: "success", message: "配齐完成" });
  assert.equal(tasks.current().batchNotice.message, "配齐完成");
  assert.equal(tasks.current().notice, null);
  assert.equal(tasks.current().busy.size, 0);
  assert.deepEqual(tasks.current().progress, {});
});

test("切库同步清空运行库任务，旧任务不能结束或覆盖新库的同名任务", () => {
  const tasks = createRuntimeTasks(() => {});
  const old = tasks.begin(["lavFilters"], "下载中");
  old.seedDownload("lavFilters");
  tasks.reset();
  assert.deepEqual(tasks.current(), {
    busy: new Map(), sandboxBusy: false, progress: {}, batchProgress: null,
    batchNotice: null, notice: null, moduleNotices: {},
  });
  tasks.progress({ moduleId: "lavFilters", percent: 90 });
  assert.deepEqual(tasks.current().progress, {});
  const next = tasks.begin(["lavFilters"], "导入中");
  old.seedDownload("lavFilters");
  old.finish({ kind: "error", message: "旧任务失败" });
  assert.equal(old.isCurrent(), false);
  assert.equal(next.isCurrent(), true);
  assert.equal(tasks.current().busy.get("lavFilters"), "导入中");
  assert.equal(tasks.current().notice, null);
  assert.deepEqual(tasks.current().progress, {});
});

test("导入源识别 MSI、EXE、压缩包与分卷，保留路径内部的引号字符", () => {
  const msi = String.raw`C:\Downloads\Game's Setup.MsI`;
  assert.equal(classifyImportSourcePath(`  "${msi}"  `), "installer");
  assert.equal(normalizeImportSourcePath(`  "${msi}"  `), msi);
  assert.equal(classifyImportSourcePath("Setup.exe"), "installer");
  for (const name of [
    "Game.zip", "Game.7z", "Game.PART1.RAR", "Game.7z.001", "Game.z01", "Game.r002",
    "Game.7z.01", "Game.7z.1000", "Game.zip.01", "Game.zip.1000", "Game.RAR.02",
    "Game.r00", "Game.r1000", "Game.001", "Game.tar", "Game.tar.001", "Game.TAR.02",
  ]) {
    assert.equal(classifyImportSourcePath(name), "archive", name);
  }
  for (const name of [
    "Game.msi.backup", "Game.msi\\folder", "", "Game.ms'i",
    "Game.7z.1", "Game.z1000", "Game.r1000\\folder", "Game.01.txt", "folder\\.01",
    "C:\\Games\\Game.2026", "C:\\Games\\Title.02",
  ]) {
    assert.equal(classifyImportSourcePath(name), "folder", name);
  }
});

test("入库通知按删除回执区分成功与部分成功，并显示后端原因", () => {
  const base = { title: "测试游戏", serialCode: "GV-001", sourceDeleted: false, sourceDeleteWarning: null };
  const deleted = describeIsolatedImport({ ...base, sourceDeleted: true }, true);
  assert.equal(deleted.kind, "success");
  assert.match(deleted.message, /已成功入库.*源文件已全部删除/);

  const warning = "部分源文件未删除（1/2）：删除原文件 Game.7z.002 失败：文件被占用";
  const kept = describeIsolatedImport({ ...base, sourceDeleteWarning: warning }, true);
  assert.equal(kept.kind, "warning");
  assert.equal(kept.message, `游戏已入库，但源文件未全部删除：${warning}`);
  assert.match(describeIsolatedImport(base, true).message, /后端未返回删除失败原因/);
  assert.equal(describeIsolatedImport(base, false).kind, "success");
  assert.doesNotMatch(describeIsolatedImport(base, false).message, /已删除|未能删除/);
});

test("首屏书架、设置和告警可先于 GPU 诊断加载，诊断失败只降级 GPU", async () => {
  const gpu = deferred();
  const settings = { vaultPath: "C:\\TestVault" };
  const games = [{ gameId: "game-a" }];
  const alerts = [{ gameId: "game-a" }];
  const api = {
    getAppSettings: async () => settings,
    listGames: async () => games,
    listSecurityAlerts: async (unresolved) => {
      assert.equal(unresolved, false);
      return alerts;
    },
    getPowerGuardStatus: async () => ({ listening: true }),
    getHostGpuStatus: () => gpu.promise,
  };
  const initial = loadInitialAppData(api);
  assert.equal(await initial.settings, settings);
  assert.deepEqual(await initial.library, [games, alerts, { listening: true }]);
  gpu.reject(new Error("显卡驱动不可用"));
  assert.equal(await initial.gpu, null);
  const thrown = loadInitialAppData({ ...api, getHostGpuStatus: () => { throw new Error("探测异常"); } });
  assert.equal(await thrown.gpu, null);
  assert.deepEqual((await thrown.library)[0], games);
});

test("首屏告警读取失败时，只有真实设置返回后才交付自定义保险库路径", async () => {
  const settings = deferred();
  const initial = loadInitialAppData({
    getAppSettings: () => settings.promise,
    listGames: async () => [],
    listSecurityAlerts: async () => { throw new Error("读取告警失败"); },
    getPowerGuardStatus: async () => null,
    getHostGpuStatus: async () => null,
  });
  let loaded;
  const applied = initial.settings.then((result) => { loaded = result; });
  await assert.rejects(initial.library, /读取告警失败/);
  assert.equal(loaded, undefined);
  const actual = { vaultPath: "自定义保险库" };
  settings.resolve(actual);
  await applied;
  assert.equal(loaded, actual);
});

test("巡检结束时抽屉已关闭仍刷新当前保险库，切库后丢弃旧巡检", async () => {
  const drawer = createDrawerScope();
  const close = drawer.open("game-a");
  const showDrawerFeedback = drawer.capture("game-a");
  const scan = deferred();
  let sameVault = true;
  let refreshes = 0;
  const run = (pending) => scanSentinelAndRefresh(
    () => pending.promise,
    async (isCurrent) => {
      assert.equal(isCurrent(), true);
      refreshes++;
    },
    () => sameVault,
  );

  const result = run(scan);
  close();
  drawer.open("game-b");
  scan.resolve("可疑文件告警");
  assert.deepEqual(await result, { result: "可疑文件告警", warning: "" });
  assert.equal(showDrawerFeedback(), false);
  assert.equal(refreshes, 1);

  const old = deferred();
  const pending = run(old);
  sameVault = false;
  old.resolve("旧保险库告警");
  await pending;
  assert.equal(refreshes, 1);
});

for (const transition of ["关闭弹窗", "切换来源"]) {
  test(`${transition}等暂存清理成功，失败后保留同一暂存编号重试`, async () => {
    let staging = "暂存编号";
    const failed = deferred();
    let changed = false;
    const next = () => { staging = null; changed = true; };
    const first = discardImportStaging(staging, () => failed.promise, next);
    assert.equal(changed, false);
    failed.reject(new Error("文件仍被占用"));
    await assert.rejects(first, /文件仍被占用.*重试关闭或清理/);
    assert.equal(staging, "暂存编号");
    assert.equal(changed, false);
    await discardImportStaging(staging, async (id) => assert.equal(id, "暂存编号"), next);
    assert.equal(staging, null);
    assert.equal(changed, true);
  });
}

test("运行库卸载成功和失败都等待重新读取状态，并保留原失败原因", async () => {
  for (const fail of [true, false]) {
    const operation = deferred();
    const read = deferred();
    const reading = deferred();
    const error = new Error("卸载暂存目录仍被占用");
    let completion = false;
    const finished = uninstallRuntimeWithRefresh(() => operation.promise, async () => {
      reading.resolve();
      await read.promise;
    }).then(() => { completion = true; });
    const failure = fail ? assert.rejects(finished, (err) => err === error) : undefined;
    if (fail) operation.reject(error);
    else operation.resolve();
    await reading.promise;
    assert.equal(completion, false);
    read.resolve();
    if (failure) await failure;
    else await finished;
  }
});

test("抽屉切换 A → B → A 后，旧 A 的快照或编辑回执都无法写回", async () => {
  const scope = createDrawerScope();
  const oldA = deferred();
  const snapshots = [];
  const closeA = scope.open("game-a");
  const acceptsA = scope.capture("game-a");
  const finishOld = oldA.promise.then((value) => { if (acceptsA()) snapshots.push(value); });
  closeA();
  const closeB = scope.open("game-b");
  assert.equal(acceptsA(), false);
  assert.equal(scope.capture("game-a")(), false);
  const acceptsB = scope.capture("game-b");
  assert.equal(acceptsB(), true);
  closeB();
  const closeAgain = scope.open("game-a");
  oldA.resolve("旧 A 的快照");
  await finishOld;
  assert.deepEqual(snapshots, []);
  assert.equal(acceptsB(), false);
  const acceptsNewA = scope.capture("game-a");
  assert.equal(acceptsNewA(), true);
  closeAgain();
  assert.equal(acceptsNewA(), false);
});

test("搬盘后封面只使用后端恢复到新保险库的路径", (context) => {
  globalThis.window = {
    __TAURI_INTERNALS__: {
      convertFileSrc: (path) => `http://asset.localhost/${encodeURIComponent(path)}`,
    },
  };
  context.after(() => { delete globalThis.window; });
  const file = "game-a_0123456789abcdef.png";
  const oldPath = ["X:", "旧库", "Covers", file].join("\\");
  const currentVault = ["Y:", "新库"].join("\\");
  const recovered = [currentVault, "Covers", file].join("\\");
  assert.equal(resolveCoverImageUrl(oldPath, currentVault, "game-a"), null);
  assert.equal(resolveCoverImageUrl(recovered, currentVault, "game-a"),
    `http://asset.localhost/${encodeURIComponent(recovered)}`);
});

test("封面只转换当前 Vault 内当前游戏的归档图片，版本号改变请求地址", (context) => {
  const root = String.raw`C:\图库 100%\Vault`;
  const path = String.raw`${root}\Covers\game-a_0123456789abcdef.png`;
  const convertCalls = [];
  globalThis.window = {
    __TAURI_INTERNALS__: {
      convertFileSrc(file, protocol) {
        convertCalls.push([file, protocol]);
        return `http://${protocol}.localhost/${encodeURIComponent(file)}`;
      },
    },
  };
  context.after(() => { delete globalThis.window; });

  const cover = resolveCoverImageUrl(path, root, "game-a");
  assert.equal(cover, `http://asset.localhost/${encodeURIComponent(path)}`);
  assert.match(cover, /%25/);
  assert.equal(resolveCoverImageUrl(path, root, "game-a", 4), `${cover}?v=4`);
  assert.equal(resolveCoverImageUrl(path.replaceAll("\\", "/"), root.toLowerCase() + "\\", "game-a"), cover);
  assert.notEqual(resolveCoverImageUrl(path.replace(".png", ".gif"), root, "game-a"), cover);
  const unc = String.raw`\\server\share\Vault`;
  assert.ok(resolveCoverImageUrl(String.raw`${unc}\Covers\game-a_0123456789abcdef.jpg`, unc, "game-a"));

  const validCalls = convertCalls.length;
  for (const invalid of [
    null, "", " ", "file:///C:/cover.png", "https://example.test/cover.png", "data:image/png;base64,AA",
    "asset://localhost/cover.png", "blob:http://localhost/1", "C:cover.png",
    path.replace("Vault", "OtherVault"), path.replace("Vault", "Vault-old"),
    path.replace("Covers", "Covers\\..\\Covers"), path.replace("Covers", "Covers\\nested"),
    path.replace("game-a", "game-b"), path.replace(".png", ".svg"), path + ":other", path + "\\",
  ]) {
    assert.equal(resolveCoverImageUrl(invalid, root, "game-a"), null, invalid);
  }
  assert.equal(convertCalls.length, validCalls);
  window.__TAURI_INTERNALS__.convertFileSrc = () => { throw new Error("协议不可用"); };
  assert.equal(resolveCoverImageUrl(path, root, "game-a"), null);
  delete globalThis.window;
  assert.equal(resolveCoverImageUrl(path, root, "game-a"), null);
});
