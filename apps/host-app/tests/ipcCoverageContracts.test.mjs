import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";
import { createUi } from "./uiHarness.mjs";

const gameId = "game-a";
const snapshotId = "snap-b";
const moduleId = "lavFilters";
const folderPath = "C:\\Contract";
const sourcePath = "C:\\Contract\\Package.zip";
const destZipPath = "C:\\Contract\\Snapshot.zip";
const settings = { vaultPath: folderPath, themeMode: "dark", shelfViewMode: "grid", defaultGpuMode: "autoVgpu", autoHideSandboxTaskbar: true };
const imported = { sourceFolderPath: folderPath, title: "示例", exeRelativePath: "Game.exe", storageMode: "managedInVault" };
const update = { gameId, notes: null, policy: { memoryMb: null } };
const save = { gameId, sourcePath, targetSlot: { kind: "documents" } };
const target = { kind: "gameDir", gameId };
const relay = { stagingId: "stage-c", relativePath: "内层\\光盘.bak", actionKind: "extractArchive", password: "本层密码" };
const finalized = { stagingId: "stage-c", title: "示例", exeRelativePath: "Game.exe" };
const patch = { gameId, patchSourcePath: sourcePath };

// 每行依次为命令名、真实包装方法调用、预期参数。省略第三项表示 invoke 只能收到一个实参。
const commands = [
  ["get_app_settings", api => api.getAppSettings()],
  ["update_app_settings", api => api.updateAppSettings(settings), { settings }],
  ["get_host_gpu_status", api => api.getHostGpuStatus()],
  ["list_games", api => api.listGames()],
  ["scan_folder_candidates", api => api.scanFolderCandidates(folderPath), { folderPath }],
  ["import_game_folder", api => api.importGameFolder(imported), { req: imported }],
  ["update_game_profile", api => api.updateGameProfile(update), { req: update }],
  ["remove_game", api => api.removeGame(gameId, false), { gameId, deleteFiles: false }],
  ["get_active_session", api => api.getActiveSession()],
  ["launch_game", api => api.launchGame(gameId), { gameId, overrideExeRelativePath: null }],
  ["preflight_launch_game", api => api.preflightLaunchGame(gameId), { gameId, overrideExeRelativePath: null }],
  ["list_game_screenshots", api => api.listGameScreenshots(gameId), { gameId }],
  ["delete_game_screenshot", api => api.deleteGameScreenshot(gameId, "01.png"), { gameId, fileName: "01.png" }],
  ["get_vault_storage_stats", api => api.getVaultStorageStats()],
  ["cleanup_orphan_staging", api => api.cleanupOrphanStaging()],
  ["open_safe_host_directory", api => api.openSafeHostDirectory(target), { target }],
  ["get_last_run_diagnostics", api => api.getLastRunDiagnostics(gameId), { gameId }],
  ["stop_active_game", api => api.stopActiveGame()],
  ["list_snapshots", api => api.listSnapshots(gameId), { gameId }],
  ["list_security_alerts", api => api.listSecurityAlerts(false), { onlyUnresolved: false }],
  ["create_manual_snapshot", api => api.createManualSnapshot(gameId, "存档"), { gameId, note: "存档" }],
  ["restore_snapshot", api => api.restoreSnapshot(gameId, snapshotId), { gameId, snapshotId }],
  ["export_game_snapshot", api => api.exportGameSnapshot(gameId, null, destZipPath), { gameId, snapshotId: null, destZipPath }],
  ["import_external_save", api => api.importExternalSave(save), { req: save }],
  ["delete_snapshot", api => api.deleteSnapshot(gameId, snapshotId), { gameId, snapshotId }],
  ["refresh_game_visuals", api => api.refreshGameVisuals(gameId), { gameId }],
  ["list_runtime_pack_status", api => api.listRuntimePackStatus()],
  ["verify_runtime_module", api => api.verifyRuntimeModule(moduleId), { moduleId }],
  ["download_runtime_module", api => api.downloadRuntimeModule(moduleId), { moduleId }],
  ["import_local_runtime_package", api => api.importLocalRuntimePackage(moduleId, sourcePath), { moduleId, sourcePath }],
  ["uninstall_runtime_module", api => api.uninstallRuntimeModule(moduleId), { moduleId }],
  ["scan_game_sentinel", api => api.scanGameSentinel(gameId), { gameId }],
  ["quarantine_shred_suspicious_files", api => api.quarantineShredSuspiciousFiles(gameId), { gameId }],
  ["rollback_alert_to_clean_snapshot", api => api.rollbackAlertToCleanSnapshot(gameId), { gameId, snapshotId: null }],
  ["get_power_guard_status", api => api.getPowerGuardStatus()],
  ["stage_isolated_import", api => api.stageIsolatedImport({ sourcePath }), { req: { sourcePath } }],
  ["continue_isolated_import", api => api.continueIsolatedImport(relay), { req: relay }],
  ["finalize_isolated_import", api => api.finalizeIsolatedImport(finalized), { req: finalized }],
  ["cancel_isolated_import", api => api.cancelIsolatedImport("stage-c"), { stagingId: "stage-c" }],
  ["apply_game_patch", api => api.applyGamePatch(patch), { req: patch }],
  ["pick_folder_dialog", api => api.pickFolderDialog(), { title: null, defaultDir: null }],
  ["pick_file_dialog", api => api.pickFileDialog("coverImage"), { filterKind: "coverImage", title: null, defaultDir: null }],
  ["pick_save_file_dialog", api => api.pickSaveFileDialog(), {
    filterKind: null, title: null, defaultDir: null, defaultFileName: null, defaultExtension: null,
  }],
];

test("43 条命令的 Rust 声明、注册、原生 invoke 和实测清单一一对应", () => {
  const names = commands.map(([name]) => name).sort();
  assert.equal(names.length, 43);
  assert.equal(new Set(names).size, 43);

  const read = path => readFileSync(new URL(path, import.meta.url), "utf8");
  const rust = read("../src-tauri/src/commands.rs");
  const declarations = [...rust.matchAll(/^\s*#\[tauri::command\]\s*(?:pub\s+)?(?:async\s+)?fn\s+(\w+)\s*\(([^)]*)\)/gm)];
  assert.equal(rust.match(/^\s*#\[tauri::command\b/gm).length, 43);
  assert.deepEqual(declarations.map(([, name]) => name).sort(), names);

  // 只比较前端负责提供的参数，State、AppHandle 和原始 IPC 请求由 Tauri 注入。
  for (const [, name, params] of declarations) {
    const keys = [...params.matchAll(/(\w+)\s*:\s*(\w+)/g)]
      .filter(([, key, type]) => type !== "State" && type !== "AppHandle"
        && !(name === "stop_active_game" && key === "request" && type === "Request"))
      .map(([, key]) => key.replace(/_([a-z])/g, (_, c) => c.toUpperCase()));
    const [, , args] = commands.find(([command]) => command === name);
    assert.deepEqual(keys.sort(), Object.keys(args ?? {}).sort(), name);
  }

  const handlers = read("../src-tauri/src/lib.rs").match(/tauri::generate_handler!\s*\[([^\]]+)\]/);
  assert.ok(handlers, "缺少 Tauri 命令注册表");
  const registered = handlers[1].replace(/\/\/.*/g, "").split(",").map(item => item.trim()).filter(Boolean);
  assert.deepEqual(registered.sort(), names.map(name => "commands::" + name));

  const source = ts.createSourceFile("nativeClient.ts", read("../src/api/nativeClient.ts"), ts.ScriptTarget.ES2022);
  const invoked = [];
  function visit(node) {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "invoke") {
      assert.ok(ts.isStringLiteral(node.arguments[0]), "invoke 命令名须可静态核对");
      invoked.push(node.arguments[0].text);
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
  assert.deepEqual(invoked.sort(), names);
});

async function checkInvoke([name, call, ...args]) {
  const expected = structuredClone([name, ...args]);
  const calls = [];
  const ui = createUi(undefined, { invoke: async (...params) => { calls.push(params); } });
  ui.window.__TAURI_INTERNALS__ = {};
  await call(ui.read("api/tauriClient").tauriClient);
  assert.deepEqual(calls, [expected], name);
}

for (const row of commands) {
  test("原生 IPC 参数 " + row[0], () => checkInvoke(row));
}

test("强制回收只传递明确确认的 ID，无顶层参数，空集合不扩充", async () => {
  for (const ids of [[], ["abcd1234-0001-4abc-8123-0123456789ab"]]) {
    await checkInvoke(["stop_active_game", api => api.stopActiveGame(ids), undefined,
      { headers: { "x-galvault-confirmed-ids": JSON.stringify(ids) } }]);
  }
});

test("原生 IPC 保留显式选项、空字符串、布尔值和指定快照", async () => {
  const overrideExeRelativePath = "Config.exe";
  const title = "选择文件";
  const defaultDir = folderPath;
  const filterKind = "snapshotZip";
  const options = { filterKind, title, defaultDir, defaultFileName: "Save.zip", defaultExtension: "zip" };
  for (const row of [
    ["launch_game", api => api.launchGame(gameId, overrideExeRelativePath), { gameId, overrideExeRelativePath }],
    ["preflight_launch_game", api => api.preflightLaunchGame(gameId, overrideExeRelativePath), { gameId, overrideExeRelativePath }],
    ["remove_game", api => api.removeGame(gameId, true), { gameId, deleteFiles: true }],
    ["list_security_alerts", api => api.listSecurityAlerts(true), { onlyUnresolved: true }],
    ["create_manual_snapshot", api => api.createManualSnapshot(gameId, ""), { gameId, note: "" }],
    ["export_game_snapshot", api => api.exportGameSnapshot(gameId, snapshotId, destZipPath), { gameId, snapshotId, destZipPath }],
    ["rollback_alert_to_clean_snapshot", api => api.rollbackAlertToCleanSnapshot(gameId, snapshotId), { gameId, snapshotId }],
    ["pick_folder_dialog", api => api.pickFolderDialog(title), { title, defaultDir: null }],
    ["pick_folder_dialog", api => api.pickFolderDialog("", defaultDir), { title: "", defaultDir }],
    ["pick_file_dialog", api => api.pickFileDialog(filterKind, title, defaultDir), { filterKind, title, defaultDir }],
    ["pick_save_file_dialog", api => api.pickSaveFileDialog(options), options],
  ]) await checkInvoke(row);
});
