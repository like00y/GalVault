import assert from "node:assert/strict";
import test from "node:test";
import { button, component, createUi, flush, mountDrawer, nodes, openApp, textOf } from "./uiHarness.mjs";

const refreshWarning = "操作已完成，列表刷新失败，请手动刷新";
const failRead = async () => { throw new Error("列表暂不可读"); };
const toast = app => nodes(app.render(), node => node.props.className?.includes("gv-floating-card"))[0];
const confirmation = app => {
  const modal = component(app.render(), "SentinelConfirmation");
  return modal && modal.type(modal.props);
};

test("设置未就绪时导入默认软渲染，迟到的全局设置不改写正在编辑的策略", async t => {
  let resolveSettings;
  const waiting = new Promise(resolve => { resolveSettings = resolve; });
  const { app, api, ui } = await openApp({
    getAppSettings: () => waiting,
    scanFolderCandidates: async folderPath => ({ folderPath, suggestedTitle: "测试", exeCandidates: ["Game.exe"] }),
  });
  t.after(app.unmount);
  component(app.render(), "TopBar").props.onOpenManualImport();
  const entry = () => component(app.render(), "ImportGameModal");
  assert.equal(entry().props.defaultGpuMode, "softwareOnly");
  const modal = ui.mount(entry().type);
  t.after(modal.unmount);
  const render = () => modal.render(entry().props);
  const field = name => nodes(render(), node => node.props.name === name)[0].props;
  const submit = index => nodes(render(), node => node.type === "form")[index].props.onSubmit({ preventDefault() {} });
  field("sourcePath").onChange({ target: { value: "C:\\测试\\新游戏" } });
  await submit(0);
  assert.equal(field("enableVgpu").checked, false);
  assert.match(textOf(render()), /暂无显卡探测结果/);
  resolveSettings({ vaultPath: "C:\\测试保险库", themeMode: "dark", shelfViewMode: "list", defaultGpuMode: "autoVgpu" });
  await flush();
  assert.equal(entry().props.defaultGpuMode, "autoVgpu");
  await submit(0);
  assert.equal(field("enableVgpu").checked, false);
  let request;
  api.importGameFolder = async req => { request = req; return { gameId: "新游戏", title: req.title, serialCode: "测试" }; };
  await submit(1);
  assert.equal(request.policy.gpuMode, "softwareOnly");
});

function checkCancelFocus(ui, modal) {
  const events = [];
  const dialog = {
    open: false,
    showModal() { this.open = true; events.push("已打开"); },
    addEventListener() {}, removeEventListener() {},
    querySelector(selector) {
      assert.equal(selector, "[data-initial-focus]");
      const targets = nodes(modal, node => node.props["data-initial-focus"]);
      assert.equal(targets.length, 1);
      assert.equal(targets[0].props.disabled, false);
      return { focus() { events.push(textOf(targets[0])); } };
    },
  };
  const native = ui.mount(modal.type, root => { root.ref.current = dialog; });
  native.render(modal.props);
  assert.deepEqual(events, ["已打开", "取消"]);
  native.unmount();
}

for (const [view, name] of [["FlatControlDeck", "书架底台"], ["SecurityCenterView", "安全中心"], ["GameDetailDrawer", "详情抽屉"]]) {
  for (const [action, label, verb] of [["shred", "粉碎可疑文件…", "粉碎"], ["rollback", "回滚至上一份干净快照…", "回滚"]]) {
    test(name + "快捷" + verb + "先确认外部目录风险，默认聚焦取消，重复确认只提交一次", async t => {
      const calls = [];
      const { app, api, ui, nav, open, games } = await openApp({
        listSecurityAlerts: async () => [{ gameId: "A", alertId: "告警", entries: [], resolved: false }],
      });
      t.after(app.unmount);
      const game = games[0];
      game.securityStatus = { kind: "suspiciousAlert", count: 1 };
      game.storageMode = { kind: "externalReference", rootDir: "C:\\测试\\外部游戏" };
      game.policy.localSaveSubdirs = ["Save", "data\\slot"];
      const updatedProfile = { ...game, securityStatus: { kind: "networkingEnabled" } };
      api.quarantineShredSuspiciousFiles = async (...args) => {
        calls.push(["shred", ...args]);
        return { updatedProfile, shreddedFiles: ["样例.cmd"] };
      };
      api.rollbackAlertToCleanSnapshot = async (...args) => {
        calls.push(["rollback", ...args]);
        return { updatedProfile, restoredSnapshot: { fileName: "备份.zip" } };
      };
      api.listGames = failRead;
      api.listSecurityAlerts = failRead;
      if (view === "SecurityCenterView") nav("security");
      if (view === "GameDetailDrawer") open("A");
      const entry = () => component(app.render(), view);
      const page = view === "GameDetailDrawer" ? mountDrawer(ui, entry()) : ui.mount(entry().type);
      t.after(page.unmount);
      const render = () => page.render(entry().props);
      button(render(), label).props.onClick();
      const first = confirmation(app);
      assert.match(textOf(first), /目标游戏《A》/);
      assert.match(textOf(first), action === "shred" ? /按游戏重新扫描.*截图中转仓.*清除.*全部可疑文件/ : /覆盖当前存档仓和注册表/);
      assert.match(textOf(first), /原地引用.*外部真实目录.*Save.*data\\slot/);
      checkCancelFocus(ui, first);
      assert.deepEqual(calls, []);
      button(first, "取消").props.onClick();
      assert.equal(confirmation(app), undefined);
      await button(first, "确认" + verb).props.onClick();
      assert.deepEqual(calls, []);

      button(render(), label).props.onClick();
      const confirm = button(confirmation(app), "确认" + verb).props.onClick;
      const submission = confirm();
      assert.equal(confirmation(app).props.busy, true);
      await confirm();
      await submission;
      assert.deepEqual(calls, [action === "shred" ? ["shred", "A"] : ["rollback", "A", null]]);
      assert.equal(confirmation(app), undefined);
      const notice = toast(app);
      assert.equal(notice.props.role, "alert");
      assert.match(textOf(notice), /告警已清除.*联网.*琥珀黄/);
      assert.ok(textOf(notice).includes(refreshWarning));
      assert.doesNotMatch(textOf(notice), /翠绿|粉碎可疑文件失败|回滚干净快照失败/);
      if (view === "GameDetailDrawer") {
        assert.ok(textOf(render()).includes(refreshWarning));
        assert.equal(entry().props.game.securityStatus.kind, "networkingEnabled");
      }
    });
  }
}

test("托管目录及未声明本体存档的原地引用不显示外部风险，提交失败保留真实原因", async t => {
  let refreshes = 0;
  const { app, api, games } = await openApp({
    quarantineShredSuspiciousFiles: async () => { throw new Error("文件被占用"); },
  });
  t.after(app.unmount);
  api.listGames = async () => { refreshes++; return games; };
  const game = games[0];
  for (const [kind, subdirs] of [["managedInVault", ["Save"]], ["externalReference", []]]) {
    game.storageMode = { kind };
    game.policy.localSaveSubdirs = subdirs;
    component(app.render(), "FlatControlDeck").props.onRequestSentinelAction("A", "shred");
    assert.doesNotMatch(textOf(confirmation(app)), /外部真实目录/);
    await button(confirmation(app), "确认粉碎").props.onClick();
    assert.match(textOf(toast(app)), /粉碎可疑文件失败.*文件被占用/);
    assert.doesNotMatch(textOf(toast(app)), /操作已完成/);
  }
  assert.equal(refreshes, 0);
});

test("粉碎回执区分断网、联网和残留告警，绿灯悬浮只说明告警和联网状态", () => {
  const ui = createUi({});
  const { describeSentinelResult } = ui.read("utils/libraryActions");
  const { StatusDot } = ui.read("components/StatusDot");
  for (const [securityStatus, kind, expected] of [
    [{ kind: "clean" }, "success", /已恢复翠绿断网隔离/],
    [{ kind: "networkingEnabled" }, "warning", /仍允许联网.*琥珀黄/],
    [{ kind: "suspiciousAlert", count: 2 }, "warning", /仍有 2 项可疑记录/],
  ]) {
    const notice = describeSentinelResult({ updatedProfile: { title: "测试游戏", securityStatus }, shreddedFiles: ["样例"] });
    assert.equal(notice.kind, kind);
    assert.match(notice.message, expected);
    if (kind === "warning") assert.doesNotMatch(notice.message, /翠绿/);
  }
  for (const isRunning of [true, false]) {
    const dot = StatusDot({ status: { kind: "clean" }, isRunning });
    assert.match(dot.props.title, /未检出未解决告警，当前断网/);
    assert.doesNotMatch(dot.props.title, /剪贴板|麦克风|摄像头/);
  }
});

test("安全中心按实际策略统计设备权限，存在联网游戏时不显示全库绿灯", async t => {
  const { app, ui, nav, games } = await openApp();
  t.after(app.unmount);
  Object.assign(games[0].policy, { networkMode: "enabled", allowClipboard: true, allowAudioInput: true });
  Object.assign(games[1].policy, { allowClipboard: true, allowVideoInput: false });
  nav("security");
  const view = component(app.render(), "SecurityCenterView");
  const page = ui.mount(view.type);
  t.after(page.unmount);
  const root = page.render(view.props);
  assert.equal(nodes(root, node => node.props.className === "gv-status-pill")[0].props["data-security"], "networkingEnabled");
  assert.match(textOf(root), /允许剪贴板共享的有 2 部.*允许麦克风输入的有 1 部.*允许摄像头输入的有 0 部/);
});

test("目录迁入与隔离转正成功后刷新失败仍关闭弹窗，保留清理提示且不重复提交", async t => {
  for (const isolated of [false, true]) {
    let writes = 0;
    const receipt = { gameId: "C", title: "新游戏", serialCode: "GV-003" };
    const { api, ui, app } = await openApp({
      scanFolderCandidates: async folderPath => ({ folderPath, suggestedTitle: receipt.title, exeCandidates: ["Game.exe"] }),
      stageIsolatedImport: async ({ sourcePath }) => ({
        stagingId: "待入库", sourcePath, sourceKind: "archive", suggestedTitle: receipt.title, exeCandidates: ["Game.exe"],
      }),
      importGameFolder: async () => { writes++; return { ...receipt, cleanupWarning: "原目录仍有残留" }; },
      finalizeIsolatedImport: async () => { writes++; return { ...receipt, sourceDeleted: false, sourceDeleteWarning: "原包仍被占用" }; },
    });
    t.after(app.unmount);
    api.listGames = failRead;
    component(app.render(), "TopBar").props.onOpenManualImport();
    const entry = () => component(app.render(), "ImportGameModal");
    const modal = ui.mount(entry().type);
    t.after(modal.unmount);
    const render = () => modal.render(entry().props);
    const field = name => nodes(render(), node => node.props.name === name)[0].props;
    const submit = () => nodes(render(), node => node.type === "form").at(-1).props.onSubmit({ preventDefault() {} });
    field("sourcePath").onChange({ target: { value: isolated ? "C:\\测试\\新游戏.zip" : "C:\\测试\\新游戏" } });
    await submit();
    if (isolated) field("deleteOriginalSource").onChange({ target: { checked: true } });
    await submit();
    assert.equal(writes, 1);
    assert.equal(entry().props.source, null);
    assert.equal(render().props.open, false);
    const notice = textOf(toast(app));
    assert.ok(notice.includes(refreshWarning));
    assert.match(notice, isolated ? /已入库.*原包仍被占用/ : /已成功入库.*原目录仍有残留/);
  }
});

test("补丁和外部存档导入成功后回读失败，结果窗口保留回执并提示手动刷新", async t => {
  for (const patch of [true, false]) {
    const { api, ui, app, open } = await openApp({
      applyGamePatch: async () => ({
        gameId: "A", securityStatus: { kind: "clean" }, exeCandidates: ["Game.exe"],
        mainExeExists: true, exitCode: 0, cleanupWarning: "临时目录未清理",
      }),
      importExternalSave: async () => ({ backupSnapshotId: "测试快照", importedFileCount: 1, importedBytes: 16 }),
      pickFolderDialog: async () => "C:\\测试\\存档",
    });
    t.after(app.unmount);
    api.listGames = failRead;
    open("A");
    const entry = () => component(app.render(), "GameDetailDrawer");
    const drawer = mountDrawer(ui, entry());
    t.after(drawer.unmount);
    const render = () => drawer.render(entry().props);
    button(render(), patch ? "安全打补丁" : "导入外部存档").props.onClick();
    const popup = () => component(render(), patch ? "PatchGameModal" : "ImportExternalSaveModal");
    const modal = ui.mount(popup().type);
    t.after(modal.unmount);
    const show = () => modal.render(popup().props);
    if (patch) {
      const input = nodes(show(), node => node.type === "input" && node.props.autoFocus)[0];
      input.props.onChange({ target: { value: "C:\\测试\\补丁.01" } });
    } else {
      button(show(), "浏览…").props.onClick();
      await flush();
    }
    await nodes(show(), node => node.type === "form")[0].props.onSubmit({ preventDefault() {} });
    await flush();
    const result = show();
    assert.match(textOf(result), patch ? /补丁已执行.*临时目录未清理/ : /存档已导入.*测试快照/);
    assert.ok(nodes(result, node => node.props.role === "alert").some(node => textOf(node).includes(refreshWarning)));
    assert.equal(nodes(result, node => node.type === "form").length, 0);
  }
});

test("巡检与切库已完成时回读错误仅提示刷新，卸载清理警告不阻止移除", async t => {
  const { api, app, nav, open, games } = await openApp({
    scanGameSentinel: async () => ({ entries: [{ relativePath: "样例.cmd" }] }),
    updateGameProfile: async () => ({ ...games[0], policy: { ...games[0].policy, networkMode: "enabled" },
      securityStatus: { kind: "networkingEnabled" } }),
    removeGame: async () => ({ cleanupWarning: "卸载后有待清理目录" }),
  });
  t.after(app.unmount);
  api.listGames = failRead;
  await component(app.render(), "FlatControlDeck").props.onScanSentinel("A");
  assert.match(textOf(toast(app)), /巡检检出 1 个可疑文件.*操作已完成，列表刷新失败，请手动刷新/);
  open("A");
  const drawer = () => component(app.render(), "GameDetailDrawer");
  await drawer().props.onUpdateGame(games[0], () => ({ policy: { networkMode: "enabled" } }));
  assert.equal(drawer().props.game.securityStatus.kind, "networkingEnabled");
  await drawer().props.onRemoveGame("A", true);
  assert.match(textOf(toast(app)), /游戏已移除.*卸载后有待清理目录/);
  assert.equal(drawer(), undefined);
  nav("settings");
  await component(app.render(), "SettingsView").props.onSwitchVault("C:\\测试保险库乙");
  assert.equal(component(app.render(), "SettingsView").props.settings.vaultPath, "C:\\测试保险库乙");
  assert.match(textOf(toast(app)), /保险库已切换.*操作已完成，列表刷新失败，请手动刷新/);
});

test("联网危险参数即使原生预检未提示也须明确继续，创建沙盒时只提示等待客体启动", async t => {
  const launches = [];
  const { app, games, shelf } = await openApp({
    preflightLaunchGame: async () => ({ canLaunch: true, warnings: [], blockingIssues: [] }),
    launchGame: async (...args) => { launches.push(args); return { gameId: "A", phase: "starting", elapsedSeconds: 0 }; },
  });
  t.after(app.unmount);
  games[0].policy = { ...games[0].policy, networkMode: "enabled", launchArgs: ["--no-sandbox"] };
  const launch = async () => {
    button(shelf(), "启动").props.onClick();
    await flush();
    const popup = component(app.render(), "LaunchPreflightModal");
    assert.deepEqual(launches, []);
    return popup.type(popup.props);
  };
  const first = await launch();
  assert.match(textOf(first), /已允许联网.*--no-sandbox/);
  button(first, "取消").props.onClick();
  assert.equal(component(app.render(), "LaunchPreflightModal"), undefined);
  button(await launch(), "忽略警告并启动").props.onClick();
  await flush();
  assert.deepEqual(launches, [["A", null]]);
  assert.match(textOf(toast(app)), /沙盒已创建，正在等待客体启动/);
  assert.doesNotMatch(textOf(app.render()), /存档与注册表守护已就绪/);
});
