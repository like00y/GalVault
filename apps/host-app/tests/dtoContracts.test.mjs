import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { createUi, nodes, textOf } from "./uiHarness.mjs";

function fixture(name) {
  return JSON.parse(readFileSync(new URL("../../../tests/contracts/" + name, import.meta.url), "utf8"));
}

// 每次使用独立的 window 和内存库，预览中的模拟等待只推进一个微任务。
function preview() {
  const ui = createUi(undefined, { invoke: () => assert.fail("预览不应触发原生调用") });
  ui.window.setTimeout = callback => queueMicrotask(callback);
  return { ui, api: ui.read("api/tauriClient").tauriClient };
}

async function nativeCall(call, expectedArgs, response) {
  const expected = structuredClone(expectedArgs);
  const calls = [];
  const ui = createUi(undefined, {
    invoke: async (...args) => {
      calls.push(args);
      return structuredClone(response);
    },
  });
  ui.window.__TAURI_INTERNALS__ = {};
  const result = await call(ui.read("api/tauriClient").tauriClient);
  assert.deepEqual(calls, [expected]);
  assert.deepEqual(result, response);
  return result;
}

test("导入保留缺省与显式空列表的差别，旧版 cpu 原样交给 Rust 兼容", async () => {
  const { newImport, explicitEmpty, legacyCpu, oldProfile } = fixture("import-policy.json");
  for (const req of [newImport, explicitEmpty, legacyCpu]) {
    await nativeCall(api => api.importGameFolder(req), ["import_game_folder", { req }]);
  }
  const { api, ui } = preview();
  const { createDefaultSandboxPolicy, createImportSandboxPolicy } = ui.read("types/models");
  const recommended = ["vcRedistDx9", "lavFilters", "notoCjkJpFonts", "openAlSoft"];
  const created = await api.importGameFolder(newImport);
  assert.deepEqual(created.policy, createImportSandboxPolicy("softwareOnly"));
  assert.deepEqual(created.policy.enabledRuntimeModules, recommended);
  const empty = await api.importGameFolder(explicitEmpty);
  assert.deepEqual(empty.policy, createImportSandboxPolicy("autoVgpu", []));
  assert.deepEqual(empty.policy.enabledRuntimeModules, []);
  assert.equal(Object.hasOwn(oldProfile.policy, "enabledRuntimeModules"), false);
  assert.deepEqual(createDefaultSandboxPolicy(oldProfile.policy.gpuMode).enabledRuntimeModules, []);
});

test("托管入库和移除只在残留时附带清理警告，正常移除仍返回 null", async () => {
  const { newImport: req, oldProfile } = fixture("import-policy.json");
  const cleanupWarning = "操作已完成，存在残留目录";
  for (const response of [oldProfile, { ...oldProfile, cleanupWarning }]) {
    await nativeCall(api => api.importGameFolder(req), ["import_game_folder", { req }], response);
  }
  const { gameId } = oldProfile;
  for (const response of [null, { cleanupWarning }]) {
    await nativeCall(api => api.removeGame(gameId, true), ["remove_game", { gameId, deleteFiles: true }], response);
  }
  const { api } = preview();
  const game = await api.importGameFolder(req);
  assert.equal(Object.hasOwn(game, "cleanupWarning"), false);
  assert.equal(await api.removeGame(game.gameId, true), null);
});

test("备注和内存更新依次写入、保留、清空，原生请求不补缺省键", async () => {
  const { set, preserve, clear } = fixture("profile-update.json");
  const { api } = preview();
  for (const [req, notes, memory] of [[set, "第二章", 8192], [preserve, "第二章", 8192], [clear, null, null]]) {
    await nativeCall(api => api.updateGameProfile(req), ["update_game_profile", { req }]);
    const game = await api.updateGameProfile(req);
    assert.equal(game.notes, notes);
    assert.equal(game.policy.memoryMb, memory);
  }
  const saved = (await api.listGames()).find(game => game.gameId === set.gameId);
  assert.equal(saved.notes, null);
  assert.equal(saved.policy.memoryMb, null);
  assert.equal(saved.policy.gameDirReadOnly, false);
});

test("预览档案使用带 kind 的存储模式与安全状态，保留 rootDir 和告警数", async () => {
  const { storageModes, securityStatuses } = fixture("tagged-enums.json");
  const { newImport, explicitEmpty } = fixture("import-policy.json");
  const { api, ui } = preview();
  const { describeSecurityStatus } = ui.read("utils/formatters");
  const games = await api.listGames();
  const managed = await api.importGameFolder(newImport);
  const external = await api.importGameFolder(explicitEmpty);
  assert.deepEqual([managed.storageMode, external.storageMode], storageModes);
  const online = await api.updateGameProfile({ gameId: "gv-stella-echo", policy: { networkMode: "enabled" } });
  const alert = games.find(game => game.securityStatus.kind === "suspiciousAlert");
  assert.deepEqual([managed.securityStatus, online.securityStatus, alert.securityStatus], securityStatuses);
  const labels = securityStatuses.map(status => describeSecurityStatus(status, false));
  assert.deepEqual(labels.map(label => label.tone), ["emerald", "amber", "coral"]);
  assert.match(labels[2].shortLabel, /\(1\)/);
});

test("外部存档的六个目标槽位及五种安全目录均按原生标签传递", async () => {
  const { storageModes, saveSlots, directoryTargets } = fixture("tagged-enums.json");
  const { explicitEmpty } = fixture("import-policy.json");
  const { api } = preview();
  const { gameId } = await api.importGameFolder(explicitEmpty);
  await api.updateGameProfile({ gameId, policy: { localSaveSubdirs: ["Save"] } });
  const { vaultPath } = await api.getAppSettings();
  const paths = ["AppData_Roaming", "AppData_Local", "AppData_LocalLow", "Documents", "SavedGames"]
    .map(folder => [vaultPath, "Profiles", gameId, "Saves", folder].join("\\"));
  paths.push(storageModes[1].rootDir + "\\Save");
  assert.equal(saveSlots.length, paths.length);
  for (const [index, targetSlot] of saveSlots.entries()) {
    const req = { gameId, sourcePath: "C:\\Contract\\Save.zip", targetSlot };
    await nativeCall(client => client.importExternalSave(req), ["import_external_save", { req }]);
    const { targetPath } = await api.importExternalSave(req);
    assert.equal(targetPath, paths[index]);
  }
  for (const target of directoryTargets) {
    await nativeCall(client => client.openSafeHostDirectory(target), ["open_safe_host_directory", { target }]);
    await api.openSafeHostDirectory(target);
  }
});

test("隔离安装参数按原始文本或数组透传，补丁保留独立的安装参数与压缩包密码", async () => {
  const { stageText, stageList, patch, archivePatch } = fixture("isolated-import-flatten.json");
  const { api, ui } = preview();
  const { classifyImportSourcePath } = ui.read("types/models");
  assert.equal(typeof stageText.installerArgs, "string");
  assert.ok(Array.isArray(stageList.installerArgs));
  for (const req of [stageText, stageList]) {
    await nativeCall(client => client.stageIsolatedImport(req), ["stage_isolated_import", { req }]);
    const stage = await api.stageIsolatedImport(req);
    assert.equal(stage.sourceKind, "installer");
    assert.equal(stage.sourcePath, req.sourcePath);
  }
  for (const [req, kind] of [[patch, "installer"], [archivePatch, "archive"]]) {
    await nativeCall(client => client.applyGamePatch(req), ["apply_game_patch", { req }]);
    assert.equal(classifyImportSourcePath(req.patchSourcePath), kind);
    assert.equal((await api.applyGamePatch(req)).exitCode, 0);
  }
});

test("隔离接力原样传递本层密码或安装参数，返回两类候选与深度", async () => {
  const { extract, installText, installList, result } = fixture("isolated-relay.json");
  for (const req of [extract, installText, installList]) {
    const received = await nativeCall(api => api.continueIsolatedImport(req), ["continue_isolated_import", { req }], result);
    assert.equal(received.stagingId, req.stagingId);
    assert.deepEqual([received.relayDepth, received.maxRelayDepth], [1, 5]);
    const [archive] = received.nestedArchiveCandidates;
    const [installer] = received.nestedInstallerCandidates;
    assert.deepEqual(archive, {
      relativePath: extract.relativePath, kind: "extractArchive", detectedFormat: "iso",
      disguisedExtension: true, partCount: 1, sizeBytes: 524288000,
    });
    assert.deepEqual(installer, {
      relativePath: installText.relativePath, kind: "runInstaller", detectedFormat: "exe",
      disguisedExtension: false, partCount: 3, sizeBytes: 262144000,
    });
  }
});

test("隔离暂存与接力透传 embeddedOffset、stagingFiles，兼容旧回执省略字段", async () => {
  const { api } = preview();
  const req = { sourcePath: "polyglot.zip" };
  const staged = await nativeCall(client => client.stageIsolatedImport(req),
    ["stage_isolated_import", { req }], await api.stageIsolatedImport(req));
  const [archive] = staged.nestedArchiveCandidates;
  assert.deepEqual(archive, {
    relativePath: "预告片.mkv", kind: "extractArchive", detectedFormat: "7z",
    disguisedExtension: true, embeddedOffset: 6758, partCount: 1, sizeBytes: 314572800,
  });

  const manual = await api.stageIsolatedImport({ sourcePath: "manual.zip" });
  assert.deepEqual(manual.exeCandidates, []);
  assert.deepEqual(manual.nestedArchiveCandidates, []);
  assert.deepEqual(manual.nestedInstallerCandidates, []);
  assert.deepEqual(manual.stagingFiles, [
    { relativePath: "payload.wim", sizeBytes: 268435456 },
    { relativePath: "readme.txt", sizeBytes: 2048 },
  ]);
  const relay = { stagingId: staged.stagingId, relativePath: archive.relativePath, actionKind: "extractArchive", password: null };
  const received = await nativeCall(client => client.continueIsolatedImport(relay), ["continue_isolated_import", { req: relay }],
    { ...staged, nestedArchiveCandidates: [], stagingFiles: manual.stagingFiles, relayDepth: 1 });
  assert.deepEqual(received.stagingFiles, manual.stagingFiles);

  const { extract, result } = fixture("isolated-relay.json");
  const legacy = await nativeCall(client => client.continueIsolatedImport(extract),
    ["continue_isolated_import", { req: extract }], result);
  assert.equal(Object.hasOwn(legacy, "stagingFiles"), false);
  assert.equal(Object.hasOwn(legacy.nestedArchiveCandidates[0], "embeddedOffset"), false);
});

test("预览仅允许对本层暂存候选执行手动解压，切到下一层后旧选择失效", async () => {
  const { api } = preview();
  await assert.rejects(api.stageIsolatedImport({ sourcePath: "未知.wim" }), /不支持的导入文件格式/);
  const { stagingId, stagingFiles } = await api.stageIsolatedImport({ sourcePath: "兜底.zip" });
  assert.equal(stagingFiles[0].relativePath, "payload.wim");
  const req = { stagingId, relativePath: stagingFiles[1].relativePath, actionKind: "extractArchive", password: null };
  await assert.rejects(api.continueIsolatedImport({ ...req, actionKind: "runInstaller" }), /不匹配/);
  await assert.rejects(api.continueIsolatedImport({ ...req, relativePath: "未列出的文件" }), /不匹配/);
  const next = await api.continueIsolatedImport(req);
  assert.equal(next.stagingId, stagingId);
  assert.match(next.exeCandidates[0], /\.exe$/);
  assert.equal(next.stagingFiles?.length ?? 0, 0);
  await assert.rejects(api.continueIsolatedImport(req), /不匹配/);
});

test("导入弹窗默认保留原件，分别说明安装器和分卷的删除范围", async () => {
  const { ui, api } = preview();
  const { ImportGameModal } = ui.read("components/ImportGameModal");
  for (const [path, expected] of [
    ["Setup.exe", /只尝试删除你选择的安装程序，保留同目录的 \.bin 文件/],
    ["Game.7z.002", /只尝试删除你选择的源文件，保留同目录的伴随文件及其他分卷/],
  ]) {
    const modal = ui.mount(ImportGameModal);
    const props = {
      source: { generation: 1, path }, defaultGpuMode: "softwareOnly", recommendedGpuMode: "softwareOnly",
      onNotify() {}, onOperationBusy() {}, onStageIsolatedImport: api.stageIsolatedImport,
    };
    modal.render(props);
    const form = nodes(modal.render(props), node => node.type === "form")[0];
    await form.props.onSubmit({ preventDefault() {} });
    const root = modal.render(props);
    const checkbox = nodes(root, node => node.props.name === "deleteOriginalSource")[0];
    assert.equal(checkbox.props.checked, false);
    const label = nodes(root, node => node.type === "label" && node.props.htmlFor === checkbox.props.id)[0];
    assert.match(textOf(label), expected);
    modal.unmount();
  }
});

test("补丁弹窗与预览同步接受两位及以上纯数字分卷，拒绝单数字和非数字后缀", async () => {
  const { ui, api } = preview();
  const { PatchGameModal } = ui.read("components/PatchGameModal");
  const [game] = await api.listGames();
  for (const suffix of ["01", "001", "0001", "12345", "1", "０１", "01.txt"]) {
    const valid = /^\d{2,}$/.test(suffix);
    const modal = ui.mount(PatchGameModal);
    const path = "C:\\测试\\补丁." + suffix;
    const submissions = [];
    const props = { game, onApply: req => { submissions.push(req); return api.applyGamePatch(req); } };
    const render = () => modal.render(props);
    nodes(render(), node => node.type === "input" && node.props.autoFocus)[0].props.onChange({ target: { value: path } });
    const form = nodes(render(), node => node.type === "form")[0];
    assert.equal(nodes(form, node => node.type === "button" && node.props.type === "submit")[0].props.disabled, !valid);
    assert.equal(Boolean(nodes(form, node => node.props.name === "archivePassword")[0]), valid);
    await form.props.onSubmit({ preventDefault() {} });
    if (valid) {
      assert.equal(submissions[0].patchSourcePath, path);
      assert.match(textOf(render()), /补丁已执行/);
    } else assert.equal(submissions.length, 0);
    modal.unmount();
  }
});

test("补丁成功页同时保留退出码、候选和清理提示，兼容没有警告的旧回执", async () => {
  const { ui } = preview();
  const { PatchGameModal } = ui.read("components/PatchGameModal");
  const warning = "清理隔离补丁工作目录失败，文件被占用";
  for (const extra of [
    { cleanupWarning: warning, postCheckWarning: "安全哨兵复扫失败", securityStatus: { kind: "suspiciousAlert", count: 0 } },
    { postCheckWarning: "候选程序扫描失败", securityStatus: { kind: "suspiciousAlert", count: 2 }, exeCandidates: [] },
    { cleanupWarning: warning }, {}, { cleanupWarning: "  " },
  ]) {
    const modal = ui.mount(PatchGameModal);
    const props = {
      game: { gameId: "game_test", title: "测试" },
      previousCandidates: ["Game.exe"],
      onApply: async () => ({
        gameId: "game_test", exeCandidates: ["Patched.exe"], mainExeExists: false,
        engineDetection: null, securityStatus: { kind: "clean" }, exitCode: 3010, ...extra,
      }),
    };
    const input = nodes(modal.render(props), node => node.type === "input" && node.props.autoFocus)[0];
    input.props.onChange({ target: { value: "Setup.msi" } });
    const form = nodes(modal.render(props), node => node.type === "form")[0];
    await form.props.onSubmit({ preventDefault() {} });
    const text = textOf(modal.render(props));
    assert.match(text, /退出码 3010/);
    if (extra.exeCandidates) {
      assert.match(text, /候选程序列表待核实/);
      assert.match(text, /安全告警 \(2\)/);
    } else {
      assert.match(text, /Patched\.exe/);
    }
    assert.doesNotMatch(text, /安全告警 \(0\)/);
    assert.equal(text.includes(warning), extra.cleanupWarning === warning);
    assert.equal(text.includes("无需重复执行"), Boolean(extra.postCheckWarning || extra.cleanupWarning?.trim()));
    if (extra.postCheckWarning) {
      assert.ok(text.includes(extra.postCheckWarning));
      assert.match(text, /复核未完成/);
      assert.doesNotMatch(text, /已找不到|移除 1 项/);
    }
    assert.doesNotMatch(text, /开始打补丁/);
    modal.unmount();
  }
});

test("隔离导入结果平铺游戏档案，删除失败仍保留入库结果并提示原因", async () => {
  const { stageText, finalize, result } = fixture("isolated-import-flatten.json");
  const received = await nativeCall(api => api.finalizeIsolatedImport(finalize), ["finalize_isolated_import", { req: finalize }], result);
  const { api, ui } = preview();
  const { describeIsolatedImport } = ui.read("utils/libraryActions");
  assert.equal(Object.hasOwn(received, "profile"), false);
  assert.equal(received.title, finalize.title);
  assert.equal(received.exeRelativePath, finalize.exeRelativePath);
  const notice = describeIsolatedImport(received, finalize.deleteOriginalSource);
  assert.equal(notice.kind, "warning");
  assert.ok(notice.message.includes(result.sourceDeleteWarning));

  const { stagingId } = await api.stageIsolatedImport(stageText);
  const created = await api.finalizeIsolatedImport({ ...finalize, stagingId });
  assert.deepEqual(Object.keys(created).sort(), Object.keys(result).sort());
  assert.deepEqual(created.policy, result.policy);
  assert.equal(created.sourceDeleted, false);
  assert.equal(describeIsolatedImport(created, true).kind, "warning");
  assert.ok((await api.listGames()).some(game => game.gameId === created.gameId && game.title === result.title));
});

test("stopping 省略任务信息时仍按游戏处理，补丁会话保留任务类别和标题", async () => {
  const { stopping, patchSession } = fixture("session-diagnostics-runtime.json");
  const { ui } = preview();
  const { isGameSession, canRecoverSession, describeSessionPhase } = ui.read("utils/sessionReader");
  const game = await nativeCall(api => api.getActiveSession(), ["get_active_session"], stopping);
  assert.equal(Object.hasOwn(game, "taskKind"), false);
  assert.equal(Object.hasOwn(game, "taskTitle"), false);
  assert.equal(isGameSession(game), true);
  assert.equal(canRecoverSession(game), false);
  assert.match(describeSessionPhase(game), /刷盘回收/);
  const patch = await nativeCall(api => api.getActiveSession(), ["get_active_session"], patchSession);
  assert.equal(isGameSession(patch), false);
  assert.equal(patch.taskTitle, "隔离打补丁");
  assert.match(describeSessionPhase(patch), /补丁/);
});

test("诊断区分无退出码与退出码 0，兼容省略和空的运行库记录", async () => {
  const { minimalDiagnostics, emptyResultsInput, diagnosticsWithExit } = fixture("session-diagnostics-runtime.json");
  const { ui } = preview();
  const { formatRunDiagnostics } = ui.read("utils/runDiagnostics");
  const gameId = "gv-stella-echo";
  const read = report => nativeCall(api => api.getLastRunDiagnostics(gameId), ["get_last_run_diagnostics", { gameId }], report);
  const minimal = await read(minimalDiagnostics);
  assert.equal(Object.hasOwn(minimal, "runtimeResults"), false);
  assert.deepEqual(emptyResultsInput.runtimeResults, []);
  const text = formatRunDiagnostics(minimal);
  assert.equal(formatRunDiagnostics({ ...minimal, ...emptyResultsInput }), text);
  assert.match(text, /暂无装配记录/);
  assert.match(text, /退出码：无记录/);
  assert.match(text, /总耗时：0 毫秒/);
  assert.doesNotMatch(text, /归档不完整|强停前未确认/);
  const failed = formatRunDiagnostics(await read({ ...minimal, archiveError: "进度文件被占用", stopFlushUnconfirmed: true }));
  assert.match(failed, /归档不完整：进度文件被占用/);
  assert.match(failed, /强停前未确认.*跳过自动快照/);
  const completed = formatRunDiagnostics(await read(diagnosticsWithExit));
  assert.match(completed, /退出码：0/);
  assert.match(completed, /已跳过（0 毫秒）/);
  assert.match(completed, /游戏运行：15 毫秒/);
});

test("运行库视图独立显示预期和实测摘要，缺少预期值时不回填", async () => {
  const { runtime } = fixture("session-diagnostics-runtime.json");
  const statuses = await nativeCall(api => api.listRuntimePackStatus(), ["list_runtime_pack_status"], [runtime]);
  const { ui } = preview();
  const view = ui.mount(ui.read("components/RuntimePackView").RuntimePackView);
  function digestRows(statuses) {
    const root = view.render({
      vaultPath: "C:\\Contract",
      runtime: { statuses, missingEssentials: [], tasks: { busy: new Map(), progress: {} } },
    });
    return nodes(root, node => node.type === "div" && node.props.children?.[1]?.type === "code" &&
      node.props.children[1].props.title).map(row => [textOf(row.props.children[0]), row.props.children[1].props.title]);
  }
  const local = ["实测源 SHA-256", runtime.installedSourceSha256];
  assert.notEqual(runtime.manifestExpectedSha256, runtime.installedSourceSha256);
  assert.deepEqual(digestRows(statuses), [["白名单 SHA-256", runtime.manifestExpectedSha256], local]);
  assert.deepEqual(digestRows([{ ...runtime, manifestExpectedSha256: null }]), [local]);
});
