import assert from "node:assert/strict";
import test from "node:test";
import { createUi } from "./uiHarness.mjs";

function loadClient(invoke, native = false) {
  const ui = createUi(undefined, { invoke });
  if (native) ui.window.__TAURI_INTERNALS__ = {};
  ui.window.setTimeout = setTimeout;
  return ui.read("api/tauriClient").tauriClient;
}

test("新增与演进的 Tauri 命令按实际签名包装参数", async () => {
  const calls = [];
  const api = loadClient(async (...args) => { calls.push(args); }, true);
  const gameId = "game-a";
  const patch = { gameId, patchSourcePath: "Patch.zip", useLocaleEmulator: false };
  const save = { gameId, sourcePath: "Save.zip", targetSlot: { kind: "localSaveSubdir", relativePath: "Save" } };
  const target = { kind: "gameScreenshotsDir", gameId };
  const update = { gameId, notes: null, playStatus: "onHold", policy: { memoryMb: null } };
  const imported = { sourceFolderPath: "Games", title: "游戏", exeRelativePath: "Game.exe", storageMode: "managedInVault", detectedEngine: "yuRis" };
  const stage = { sourcePath: "Game.zip" };
  const relay = { stagingId: "stage-a", relativePath: "安装\\setup.exe", actionKind: "runInstaller", installerArgs: ["/S"] };
  const finalized = { stagingId: "stage-a", title: "游戏", exeRelativePath: "Game.exe" };

  await api.scanFolderCandidates("Games");
  await api.importGameFolder(imported);
  await api.updateGameProfile(update);
  await api.getActiveSession();
  await api.launchGame(gameId);
  await api.launchGame(gameId, "Config.exe");
  await api.getLastRunDiagnostics(gameId);
  await api.preflightLaunchGame(gameId, "Config.exe");
  await api.applyGamePatch(patch);
  await api.exportGameSnapshot(gameId, null, "Current.zip");
  await api.pickSaveFileDialog({ filterKind: "snapshotZip", defaultFileName: "Current.zip" });
  await api.pickFileDialog("snapshotZip");
  await api.importExternalSave(save);
  await api.listGameScreenshots(gameId);
  await api.deleteGameScreenshot(gameId, "01.png");
  await api.getVaultStorageStats();
  await api.cleanupOrphanStaging();
  await api.openSafeHostDirectory(target);
  await api.openSafeHostDirectory({ kind: "runtimePackDir" });
  await api.stageIsolatedImport(stage);
  await api.continueIsolatedImport(relay);
  await api.finalizeIsolatedImport(finalized);
  assert.deepEqual(calls, [
    ["scan_folder_candidates", { folderPath: "Games" }],
    ["import_game_folder", { req: imported }],
    ["update_game_profile", { req: update }],
    ["get_active_session"],
    ["launch_game", { gameId, overrideExeRelativePath: null }],
    ["launch_game", { gameId, overrideExeRelativePath: "Config.exe" }],
    ["get_last_run_diagnostics", { gameId }],
    ["preflight_launch_game", { gameId, overrideExeRelativePath: "Config.exe" }],
    ["apply_game_patch", { req: patch }],
    ["export_game_snapshot", { gameId, snapshotId: null, destZipPath: "Current.zip" }],
    ["pick_save_file_dialog", {
      filterKind: "snapshotZip", title: null, defaultDir: null, defaultFileName: "Current.zip", defaultExtension: null,
    }],
    ["pick_file_dialog", { filterKind: "snapshotZip", title: null, defaultDir: null }],
    ["import_external_save", { req: save }],
    ["list_game_screenshots", { gameId }],
    ["delete_game_screenshot", { gameId, fileName: "01.png" }],
    ["get_vault_storage_stats"],
    ["cleanup_orphan_staging"],
    ["open_safe_host_directory", { target }],
    ["open_safe_host_directory", { target: { kind: "runtimePackDir" } }],
    ["stage_isolated_import", { req: stage }],
    ["continue_isolated_import", { req: relay }],
    ["finalize_isolated_import", { req: finalized }],
  ]);
});

test("浏览器导入和更新支持新版字段、旧策略字段及显式清空", async () => {
  const api = loadClient(() => assert.fail("浏览器预览不应调用 Tauri"));
  const initial = await api.listGames();
  assert.deepEqual(new Set(initial.map((g) => g.playStatus)), new Set(["unplayed", "playing", "completed", "onHold"]));
  const sourceFolderPath = "C:/Preview/RPG";
  const scan = await api.scanFolderCandidates(sourceFolderPath);
  assert.equal(scan.engineDetection.engine, "rpgMakerLegacy");
  const created = await api.importGameFolder({
    sourceFolderPath, title: "导入预览", exeRelativePath: "Game.exe", storageMode: "managedInVault",
    policy: { gpuMode: "softwareOnly" },
  });
  const { gameId } = created;
  assert.equal(created.playStatus, "unplayed");
  assert.equal(created.lastPlayedAt, null);
  assert.equal(created.detectedEngine, scan.engineDetection.engine);
  assert.equal(created.notes, null);
  assert.deepEqual(created.policy.launchArgs, []);
  assert.deepEqual(created.policy.localSaveSubdirs, []);
  assert.equal(created.policy.memoryMb, null);
  assert.ok(created.policy.enabledRuntimeModules.length > 0);
  const updated = await api.updateGameProfile({
    gameId, playStatus: "completed", notes: "结局", policy: { launchArgs: ["-windowed"], memoryMb: 4096, localSaveSubdirs: ["Save"] },
  });
  updated.policy.launchArgs.push("客户端临时修改");
  updated.policy.localSaveSubdirs.push("Other");
  const preserved = await api.updateGameProfile({ gameId, policy: { networkMode: "enabled" } });
  assert.equal(preserved.notes, "结局");
  assert.equal(preserved.policy.memoryMb, 4096);
  assert.deepEqual(preserved.policy.launchArgs, ["-windowed"]);
  assert.deepEqual(preserved.policy.localSaveSubdirs, ["Save"]);
  const cleared = await api.updateGameProfile({ gameId, notes: null, policy: { memoryMb: null } });
  assert.equal(cleared.notes, null);
  assert.equal(cleared.policy.memoryMb, null);
  assert.equal(cleared.playStatus, "completed");
  assert.equal(cleared.policy.networkMode, "enabled");
});

test("原生补丁在触发 invoke 前拒绝 Locale Emulator", async (context) => {
  const invoke = context.mock.fn();
  const api = loadClient(invoke, true);
  await assert.rejects(api.applyGamePatch({
    gameId: "game-a", patchSourcePath: "Patch.zip", useLocaleEmulator: true,
  }), /不支持 Locale Emulator/);
  assert.equal(invoke.mock.callCount(), 0);
});

test("浏览器预览切库隔离游戏、截图和迟到的运行库写入，路径别名可找回原库", async () => {
  const api = loadClient(() => assert.fail("浏览器预览不应调用 Tauri"));
  const settings = await api.getAppSettings();
  const switchVault = (vaultPath) => api.updateAppSettings({ ...settings, vaultPath });
  const gameId = "gv-stella-echo";
  const game = async () => (await api.listGames()).find((entry) => entry.gameId === gameId);
  const runtime = async () => (await api.listRuntimePackStatus()).find((entry) => entry.moduleId === "dotNetXna");
  const pathA = "C:\\Preview-A";
  const pathB = "C:\\Preview-B";
  await switchVault(pathA);
  const [screenshot] = await api.listGameScreenshots(gameId);
  assert.equal(screenshot.filePath, [pathA, "Screenshots", gameId, screenshot.fileName].join("\\"));
  await api.updateGameProfile({ gameId, notes: "A 库专用备忘" });
  await api.deleteGameScreenshot(gameId, screenshot.fileName);
  const installation = api.downloadRuntimeModule("dotNetXna");

  await switchVault(pathB);
  assert.notEqual((await game()).notes, "A 库专用备忘");
  const [screenshotB] = await api.listGameScreenshots(gameId);
  assert.equal(screenshotB.filePath, [pathB, "Screenshots", gameId, screenshot.fileName].join("\\"));
  await installation;
  assert.equal((await runtime()).installed, false);

  assert.equal((await switchVault(" c:/PREVIEW-a/ ")).vaultPath, pathA);
  assert.equal((await game()).notes, "A 库专用备忘");
  assert.deepEqual(await api.listGameScreenshots(gameId), []);
  assert.equal((await runtime()).installed, true);
});

test("浏览器预览分仓折叠路径分量和重复分隔符，且不越过盘符或 UNC 根", async () => {
  const api = loadClient(() => assert.fail("浏览器预览不应调用 Tauri"));
  const settings = await api.getAppSettings();
  const switchVault = (vaultPath) => api.updateAppSettings({ ...settings, vaultPath });
  const gameId = "gv-stella-echo";
  for (const [vaultPath, aliases] of [
    ["C:\\Review\\Shelf", [
      "C:\\Review\\Shelf\\.",
      "C:/Review/Other/../Shelf/",
      "c://../Review///Shelf//",
    ]],
    ["\\\\Server\\Share\\Shelf", [
      "//SERVER///Share//../../Shelf/.",
    ]],
  ]) {
    await switchVault(vaultPath);
    const [screenshot] = await api.listGameScreenshots(gameId);
    assert.equal(screenshot.filePath, [vaultPath, "Screenshots", gameId, screenshot.fileName].join("\\"));
    await api.updateGameProfile({ gameId, notes: vaultPath });
    for (const alias of aliases) {
      assert.equal((await switchVault(alias)).vaultPath, vaultPath);
      assert.equal((await api.listGames()).find((game) => game.gameId === gameId).notes, vaultPath);
      assert.equal((await api.listGameScreenshots(gameId))[0].filePath, screenshot.filePath);
    }
  }
});

test("浏览器模拟沙盒任务、存档、截图和空间统计", async () => {
  const api = loadClient(() => assert.fail("浏览器预览不应调用 Tauri"));
  const gameId = "gv-stella-echo";
  const before = (await api.listGames()).find((game) => game.gameId === gameId);
  const stage = await api.stageIsolatedImport({ sourcePath: "C:/Preview/RPG.zip" });
  assert.equal(stage.engineDetection.engine, "rpgMakerLegacy");
  const imported = await api.finalizeIsolatedImport({ stagingId: stage.stagingId, title: "预览", exeRelativePath: stage.exeCandidates[0] });
  assert.equal(imported.detectedEngine, stage.engineDetection.engine);
  assert.equal(imported.sourceDeleted, false);
  assert.equal(imported.lastPlayedAt, null);

  await assert.rejects(api.applyGamePatch({ gameId, patchSourcePath: "Patch.zip", useLocaleEmulator: true }), /不支持 Locale Emulator/);
  const patch = api.applyGamePatch({ gameId, patchSourcePath: "Patch.zip" });
  assert.equal((await api.getActiveSession()).taskKind, "patchGame");
  assert.equal((await api.preflightLaunchGame(gameId)).canLaunch, false);
  await api.stopActiveGame();
  assert.equal((await api.getActiveSession()).taskKind, "patchGame");
  assert.deepEqual(await patch, {
    gameId, exeCandidates: [before.exeRelativePath], engineDetection: null, mainExeExists: true,
    securityStatus: before.securityStatus, exitCode: 0,
  });
  assert.equal(await api.getActiveSession(), null);
  assert.equal(await api.getLastRunDiagnostics(gameId), null);
  assert.equal((await api.listGames()).find((game) => game.gameId === gameId).totalPlaySeconds, before.totalPlaySeconds);
  assert.equal((await api.preflightLaunchGame(gameId, "Config.txt")).blockingIssues[0].code, "invalidExePath");
  await api.launchGame(gameId, "Config.exe");
  await api.stopActiveGame();
  assert.ok((await api.getLastRunDiagnostics(gameId)).phaseTimingsMs.gameRunMs > 0);

  assert.equal((await api.exportGameSnapshot(gameId, null, "Preview.zip")).snapshotId, null);
  const result = await api.importExternalSave({ gameId, sourcePath: "Save.zip", targetSlot: { kind: "documents" } });
  assert.ok((await api.listSnapshots(gameId)).some((snapshot) => snapshot.snapshotId === result.backupSnapshotId));
  assert.match(result.targetPath, /Saves\\Documents$/);
  assert.equal(await api.pickSaveFileDialog(), null);

  const [screenshot] = await api.listGameScreenshots(gameId);
  const beforeDelete = await api.getVaultStorageStats();
  await api.deleteGameScreenshot(gameId, screenshot.fileName);
  assert.deepEqual(await api.listGameScreenshots(gameId), []);
  const afterDelete = await api.getVaultStorageStats();
  assert.equal(afterDelete.screenshotsBytes, 0);
  assert.equal(beforeDelete.totalBytes - afterDelete.totalBytes, screenshot.sizeBytes);
  assert.deepEqual(await api.cleanupOrphanStaging(), { removedCount: 0, reclaimedBytes: 0, skippedCount: 0 });
  await api.openSafeHostDirectory({ kind: "gameSnapshotsDir", gameId });
});
