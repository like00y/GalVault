import assert from "node:assert/strict";
import test from "node:test";
import { button, component, flush, mountDrawer, nodes, openApp, textOf } from "./uiHarness.mjs";

const preventDefault = () => {};
const cleanReport = { canLaunch: true, blockingIssues: [], warnings: [] };

function deferred() {
  let resolve, reject;
  const promise = new Promise((done, fail) => { resolve = done; reject = fail; });
  return { promise, resolve, reject };
}

test("安全中心显示电源监听启动失败原因，兼容省略错误字段的状态", async (t) => {
  const failed = { listening: false, suspendEventsHandled: 0, lastError: "创建隐藏电源监听窗口失败" };
  const { ui, app, nav } = await openApp({ getPowerGuardStatus: async () => failed });
  t.after(app.unmount);
  nav("security");
  const { type, props } = component(app.render(), "SecurityCenterView");
  const page = ui.mount(type);
  t.after(page.unmount);
  const unavailable = textOf(page.render(props));
  assert.match(unavailable, /电源监听不可用/);
  assert.ok(unavailable.includes(failed.lastError));
  assert.doesNotMatch(unavailable, /监听状态同步中/);
  const runtimeError = { listening: true, suspendEventsHandled: 1, lastError: "注册表兜底刷盘失败，退出码为 7" };
  const warning = textOf(page.render({ ...props, powerGuardStatus: runtimeError }));
  assert.match(warning, /实时监听中/);
  assert.match(warning, /最近一次电源刷盘出现异常/);
  assert.ok(warning.includes(runtimeError.lastError));
  assert.doesNotMatch(warning, /电源监听不可用/);
  const ready = textOf(page.render({ ...props, powerGuardStatus: { listening: true, suspendEventsHandled: 0 } }));
  assert.match(ready, /实时监听中/);
  assert.ok(!ready.includes(failed.lastError));
  assert.ok(!ready.includes(runtimeError.lastError));
});

test("巡检和审计页粉碎的安全状态均能挡住迟到的策略回执", async (context) => {
  const clean = { kind: "clean" };
  const red = { kind: "suspiciousAlert", count: 1 };
  for (const [action, before, after, stale] of [
    ["巡检", clean, red, { kind: "networkingEnabled" }],
    ["粉碎", red, clean, red],
  ]) {
    await context.test(action, async () => {
      const reply = deferred();
      const sent = deferred();
      const { api, app, open, nav, games } = await openApp({
        updateGameProfile: (request) => { sent.resolve(request); return reply.promise; },
      });
      const networkMode = action === "巡检" ? "enabled" : "disabled";
      const previousMode = networkMode === "enabled" ? "disabled" : "enabled";
      let stored = { ...games[0], policy: { ...games[0].policy, networkMode: previousMode }, securityStatus: before };
      api.listGames = async () => [stored, games[1]];
      open("A");
      const drawer = () => component(app.render(), "GameDetailDrawer").props;
      await drawer().onAlertsChanged();
      const { game, onUpdateGame } = drawer();
      const saving = onUpdateGame(game, () => ({ policy: { networkMode } }));
      assert.deepEqual(await sent.promise, { gameId: "A", policy: { networkMode } });

      const policy = { ...game.policy, networkMode };
      stored = { ...stored, policy, securityStatus: after };
      const refresh = deferred();
      let shredding;
      if (action === "巡检") {
        api.scanGameSentinel = async () => ({ gameId: "A", entries: [{ relativePath: "run.cmd" }] });
        await drawer().onScanSentinel("A");
      } else {
        api.quarantineShredSuspiciousFiles = async () => ({ updatedProfile: stored, shreddedFiles: ["run.cmd"] });
        api.listGames = () => refresh.promise;
        nav("security");
        component(app.render(), "SecurityCenterView").props.onRequestSentinelAction("A", "shred");
        assert.deepEqual(drawer().game.securityStatus, before);
        shredding = component(app.render(), "SentinelConfirmation").props.onConfirm();
        await flush();
      }
      assert.deepEqual(drawer().game.securityStatus, after);

      reply.resolve({ ...game, policy, securityStatus: stale });
      await saving;
      refresh.resolve([stored, games[1]]);
      await shredding;
      assert.equal(drawer().game.policy.networkMode, networkMode);
      assert.deepEqual(drawer().game.securityStatus, after);
    });
  }
});

test("相册首次扫描写入告警后回读当前保险库，即使抽屉已关闭或截图读取失败", async (context) => {
  for (const scenario of ["open", "closed", "readError", "switched", "switchRejected"]) {
    await context.test(scenario, async () => {
      const pending = deferred();
      const alert = { gameId: "A", resolved: false, entries: [] };
      const { api, ui, app, open, nav, games } = await openApp({ listGameScreenshots: () => pending.promise });
      const originalVault = (await api.getAppSettings()).vaultPath;
      let alerts = [];
      api.listGames = async () => (await api.getAppSettings()).vaultPath === originalVault
        ? games.map((game) => game.gameId === "A" && alerts.length
          ? { ...game, securityStatus: { kind: "suspiciousAlert", count: 1 } } : game)
        : games;
      let alertReads = 0;
      api.listSecurityAlerts = async () => {
        alertReads++;
        return (await api.getAppSettings()).vaultPath === originalVault ? alerts : [];
      };

      open("A");
      const element = component(app.render(), "GameDetailDrawer");
      assert.equal(element.props.game.securityStatus.kind, "clean");
      const drawer = mountDrawer(ui, element);
      const gallery = component(drawer.root, "GameScreenshotsSection");
      ui.mount(gallery.type).render(gallery.props);
      if (scenario === "closed" || scenario === "switchRejected") drawer.close();
      let deniedSwitch;
      const switchWrite = deferred();
      if (scenario === "switchRejected") {
        api.updateAppSettings = () => switchWrite.promise;
        nav("settings");
        const { onSwitchVault } = component(app.render(), "SettingsView").props;
        deniedSwitch = assert.rejects(onSwitchVault("C:\\Window3-Test-B"), /原库占用/);
        await flush();
      }
      if (scenario === "switched") {
        drawer.unmount();
        nav("settings");
        await component(app.render(), "SettingsView").props.onSwitchVault("C:\\Window3-Test-B");
      }
      const readsBefore = alertReads;
      alerts = [alert];
      if (scenario === "readError") pending.reject(new Error("截图归档失败"));
      else pending.resolve([]);
      await flush();
      if (deniedSwitch) {
        assert.equal(alertReads, readsBefore);
        switchWrite.reject(new Error("原库占用"));
        await deniedSwitch;
        await flush();
      }
      const root = app.render();
      const changedDrawer = component(root, "GameDetailDrawer");
      const switched = scenario === "switched";
      assert.equal(alertReads - readsBefore, switched ? 0 : 1);
      assert.equal(component(root, "Sidebar").props.unresolvedAlertCount, switched ? 0 : 1);
      if (scenario === "open" || scenario === "readError") {
        assert.equal(changedDrawer.props.game.securityStatus.kind, "suspiciousAlert");
        assert.deepEqual(changedDrawer.props.alertsForGame, [alert]);
      } else assert.equal(changedDrawer, undefined);
    });
  }
});

test("相册回读在安全告警刷新失败时仍应用游戏红标并提示失败项", async () => {
  const pending = deferred();
  const { api, ui, app, open, games } = await openApp({ listGameScreenshots: () => pending.promise });
  open("A");
  const element = component(app.render(), "GameDetailDrawer");
  assert.equal(element.props.game.securityStatus.kind, "clean");
  const drawer = mountDrawer(ui, element);
  const gallery = component(drawer.root, "GameScreenshotsSection");
  ui.mount(gallery.type).render(gallery.props);

  const red = { kind: "suspiciousAlert", count: 1 };
  api.listGames = async () => [{ ...games[0], securityStatus: red }, games[1]];
  api.listSecurityAlerts = async () => { throw new Error("告警服务不可用"); };
  pending.resolve([]);
  await flush();

  const root = app.render();
  assert.deepEqual(component(root, "GameDetailDrawer").props.game.securityStatus, red);
  assert.match(textOf(nodes(root, (node) => node.props.role === "status")[0]), /安全告警刷新失败/);
});

test("真实书架列表启动的迟到报告不会在选中 B 或打开 B 详情后启动 A 或弹窗", async (context) => {
  for (const scenario of ["selection", "details", "navigation", "vault"]) {
    await context.test(scenario, async () => {
      const pending = deferred();
      const preflights = [];
      const launches = [];
      const { app, shelf, nav } = await openApp({
        preflightLaunchGame(id) { preflights.push(id); return pending.promise; },
        async launchGame(id) { launches.push(id); },
      });
      let switchVault;
      if (scenario === "vault") {
        nav("settings");
        switchVault = component(app.render(), "SettingsView").props.onSwitchVault;
        nav("shelf");
      }
      const rows = nodes(shelf(), (node) => node.type === "tr" && Boolean(node.key));
      button(rows[0], "启动").props.onClick();
      assert.deepEqual(preflights, ["A"]);
      if (scenario === "selection") rows[1].props.onClick();
      if (scenario === "details") button(rows[1], "配置 B").props.onClick();
      if (scenario === "navigation") nav("security");
      if (switchVault) await switchVault("C:\\Window3-Test-B");
      const warning = { code: "runtimeMissing", detail: "缺少运行库" };
      pending.resolve(scenario === "details" ? { ...cleanReport, warnings: [warning] } : cleanReport);
      await flush();
      const root = app.render();
      assert.deepEqual(launches, []);
      assert.equal(component(root, "LaunchPreflightModal"), undefined);
      if (scenario === "details") assert.equal(component(root, "GameDetailDrawer").props.game.gameId, "B");
    });
  }
});

test("列表行尾连续启动 A 和 B 时选中 B，迟到的 A 预检不能启动或弹窗", async (context) => {
  const warning = { code: "runtimeMissing", detail: "缺少运行库" };
  for (const [scenario, report] of [
    ["A 预检通过", cleanReport],
    ["A 预检需要确认", { ...cleanReport, warnings: [warning] }],
  ]) {
    await context.test(scenario, async () => {
      const pending = { A: deferred(), B: deferred() };
      const preflights = [];
      const launches = [];
      const { app, shelf } = await openApp({
        preflightLaunchGame(id) { preflights.push(id); return pending[id].promise; },
        async launchGame(id) { launches.push(id); return { gameId: id }; },
      });
      const rows = () => nodes(shelf(), (node) => node.type === "tr" && Boolean(node.key));
      button(rows()[0], "启动").props.onClick();
      assert.deepEqual(preflights, ["A"]);
      button(rows()[1], "启动").props.onClick();
      assert.deepEqual(preflights, ["A", "B"]);
      assert.equal(component(app.render(), "ShelfListView").props.focusedIndex, 1);

      pending.A.resolve(report);
      await flush();
      assert.deepEqual(launches, []);
      assert.equal(component(app.render(), "LaunchPreflightModal"), undefined);
      pending.B.resolve(cleanReport);
      await flush();
      assert.deepEqual(launches, ["B"]);
    });
  }
});

test("同游戏关开相册复用 IPC，预检等待失败的读取，启动等待预检期间发起的刷新", async () => {
  const scan = deferred();
  const refresh = deferred();
  const other = deferred();
  const preflight = deferred();
  const calls = [];
  let aScans = 0;
  const { ui, app, open } = await openApp({
    listGameScreenshots(id) {
      calls.push("相册 " + id);
      if (id === "B") return other.promise;
      return (++aScans === 1 ? scan : refresh).promise;
    },
    preflightLaunchGame(id) { calls.push("预检 " + id); return preflight.promise; },
    async launchGame(id) { calls.push("启动 " + id); return { gameId: id }; },
  });
  const show = (id) => {
    open(id);
    const drawer = mountDrawer(ui, component(app.render(), "GameDetailDrawer"));
    const gallery = component(drawer.root, "GameScreenshotsSection");
    const mountedGallery = ui.mount(gallery.type);
    const renderGallery = () => mountedGallery.render(gallery.props);
    renderGallery();
    return { ...drawer, renderGallery };
  };

  show("A").close();
  show("B").close();
  const drawer = show("A");
  button(drawer.root, "在隔离沙盒中启动").props.onClick();
  assert.deepEqual(calls, ["相册 A", "相册 B"]);
  scan.reject(new Error("相册失败"));
  await flush();
  assert.deepEqual(calls, ["相册 A", "相册 B", "预检 A"]);
  button(drawer.renderGallery(), "刷新截图").props.onClick();
  preflight.resolve(cleanReport);
  await flush();
  assert.deepEqual(calls, ["相册 A", "相册 B", "预检 A", "相册 A"]);
  refresh.resolve([]);
  await flush();
  assert.deepEqual(calls, ["相册 A", "相册 B", "预检 A", "相册 A", "启动 A"]);
  other.resolve([]);
  await flush();
});

test("抽屉启动等待相册时关闭，相册回执先于 close 事件也不启动", async (context) => {
  const warning = { code: "runtimeMissing", detail: "缺少运行库" };
  for (const [scenario, report] of [
    ["预检通过直启", cleanReport],
    ["预检告警后确认启动", { ...cleanReport, warnings: [warning] }],
  ]) {
    await context.test(scenario, async () => {
      const preflight = deferred();
      const screenshots = deferred();
      const calls = [];
      const { ui, app, open } = await openApp({
        listGameScreenshots() { calls.push("相册"); return screenshots.promise; },
        preflightLaunchGame() { calls.push("预检"); return preflight.promise; },
        async launchGame() { calls.push("启动"); },
      });
      open("A");
      let dispatchClose;
      const drawer = mountDrawer(ui, component(app.render(), "GameDetailDrawer"), (dispatch) => {
        dispatchClose = dispatch;
      });
      button(drawer.root, "在隔离沙盒中启动").props.onClick();
      const gallery = component(drawer.root, "GameScreenshotsSection");
      ui.mount(gallery.type).render(gallery.props);
      preflight.resolve(report);
      await flush();
      if (report.warnings.length) {
        component(app.render(), "LaunchPreflightModal").props.onContinue();
      }
      assert.deepEqual(calls, ["预检", "相册"]);

      button(drawer.root, "关闭详情抽屉").props.onClick();
      assert.equal(typeof dispatchClose, "function");
      screenshots.resolve([]);
      await flush();
      assert.deepEqual(calls, ["预检", "相册"]);
      const root = app.render();
      assert.equal(component(root, "GameDetailDrawer").props.launchingGameId, null);
      assert.equal(component(root, "LaunchPreflightModal"), undefined);
      dispatchClose();
    });
  }
});

test("配件箱启动运行库沙盒任务后，书架补丁入口、旧提交回调、外部导入和孤立暂存清理均受限", async () => {
  const pending = deferred();
  let patchCalls = 0;
  const { ui, app, open, nav } = await openApp({
    downloadRuntimeModule: () => pending.promise,
    async applyGamePatch() { patchCalls++; },
    getVaultStorageStats: async () => ({
      orphanStagingCount: 1, orphanStagingBytes: 0, totalBytes: 0, availableBytes: null,
      gamesBytes: 0, profilesBytes: 0, snapshotsBytes: 0, screenshotsBytes: 0,
      coversBytes: 0, runtimePackBytes: 0, stagingBytes: 0, otherBytes: 0,
    }),
  });
  open("A");
  const staleDrawer = component(app.render(), "GameDetailDrawer");
  staleDrawer.props.onClose("A");
  nav("runtime");
  const runtime = component(app.render(), "RuntimePackView").props.runtime;
  await flush();
  const work = runtime.runModule("vcRedistDx9", "download");
  await assert.rejects(staleDrawer.props.onApplyPatch({ gameId: "A" }), /运行库任务/);
  nav("shelf");
  open("A");
  const element = component(app.render(), "GameDetailDrawer");
  const drawer = mountDrawer(ui, element);
  assert.equal(button(drawer.root, "安全打补丁").props.disabled, true);
  assert.equal(button(drawer.root, "导入外部存档").props.disabled, true);
  assert.match(textOf(drawer.root), /沙盒正用于运行库任务/);
  assert.equal(patchCalls, 0);
  drawer.close();
  nav("settings");
  const settings = component(app.render(), "SettingsView");
  const settingsRoot = ui.mount(settings.type).render(settings.props);
  const card = component(settingsRoot, "VaultStorageCard");
  const storage = ui.mount(card.type);
  storage.render(card.props);
  await flush();
  assert.equal(button(storage.render(card.props), "清理孤立暂存").props.disabled, true);
  pending.resolve({ moduleId: "vcRedistDx9", verificationState: "verified" });
  assert.equal(await work, true);
  assert.equal(component(app.render(), "SettingsView").props.sandboxBusyReason, null);
});

test("启动参数、内存和本体存档路径保存失败保留原文，成功后才清空，关闭后迟到响应不清草稿", async () => {
  let write;
  const sent = [];
  const { ui, app, open, games } = await openApp({
    updateGameProfile(req) {
      sent.push(req.policy);
      return write.promise.then(() => ({ ...games[0], policy: { ...games[0].policy, ...req.policy } }));
    },
  });
  open("A");
  const element = component(app.render(), "GameDetailDrawer");
  const drawer = mountDrawer(ui, element);
  const settings = component(drawer.root, "GameStartupSettings");
  const form = ui.mount(settings.type);
  const fields = () => nodes(form.render(settings.props), (node) => node.type === "form");
  const input = (index) => nodes(fields()[index], (node) => node.type === "input")[0];
  const submit = (index) => fields()[index].props.onSubmit({ preventDefault });

  for (const [index, draft, expected] of [
    [0, " --debug  ", { launchArgs: [" --debug  "] }],
    [1, " 8192 ", { memoryMb: 8192 }],
    [2, "save/slot", { localSaveSubdirs: ["save\\slot"] }],
  ]) {
    input(index).props.onChange({ target: { value: draft } });
    write = deferred();
    submit(index);
    await flush();
    assert.equal(input(index).props.value, draft);
    assert.deepEqual(sent.at(-1), expected);
    write.reject(new Error("保存失败"));
    await flush();
    assert.equal(input(index).props.value, draft);
    write = deferred();
    submit(index);
    write.resolve();
    await flush();
    assert.equal(input(index).props.value, "");
  }

  input(0).props.onChange({ target: { value: "旧抽屉草稿" } });
  write = deferred();
  submit(0);
  await flush();
  drawer.close();
  open("B");
  write.resolve();
  await flush();
  assert.equal(input(0).props.value, "旧抽屉草稿");
  assert.equal(component(app.render(), "GameDetailDrawer").props.game.gameId, "B");
});
