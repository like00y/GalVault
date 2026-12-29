import assert from "node:assert/strict";
import test from "node:test";
import { button, component, createUi, flush, mountDrawer, nodes, textOf } from "./uiHarness.mjs";

const byClass = (root, name) => nodes(root, (node) => node.props.className?.split(" ").includes(name));
const byRole = (root, role) => nodes(root, (node) => node.props.role === role);

function mountApp(t, ui) {
  const app = ui.mount(ui.read("App").App);
  t.after(app.unmount);
  return (name) => component(app.render(), name);
}

function mountSidebar(t, ui) {
  const app = mountApp(t, ui);
  const sidebar = ui.mount(ui.read("components/Sidebar").Sidebar);
  return (collapsed) => {
    const root = sidebar.render(app("Sidebar").props);
    const toggle = button(root, collapsed ? "展开侧栏" : "收起侧栏");
    assert.equal(root.props["data-collapsed"], collapsed);
    assert.equal(toggle.props["aria-expanded"], !collapsed);
    return toggle.props;
  };
}

test("待命只在底栏播报，活跃会话在展开与折叠侧栏均保留回收操作", (t) => {
  const ui = createUi();
  const app = ui.mount(ui.read("App").App);
  t.after(app.unmount);
  const root = app.render();
  const [status] = byRole(byClass(root, "gv-statusbar")[0], "status");
  assert.match(status.props["aria-label"], /沙盒待命.*wsb\.exe.*宿主机零执行.*默认断网/);
  assert.equal(textOf(status), "沙盒待命 (wsb.exe)");
  const { Sidebar } = ui.read("components/Sidebar");
  for (const collapsed of [false, true]) {
    const props = { ...component(root, "Sidebar").props, collapsed };
    const idle = Sidebar(props);
    assert.equal(byClass(idle, "gv-rail-footer").length, 0);
    assert.doesNotMatch(textOf(idle), /沙盒待命|wsb\.exe/);
    const activeSession = { phase: "running", gameId: "A", elapsedSeconds: 12 };
    const [footer] = byClass(Sidebar({ ...props, activeSession }), "gv-rail-footer");
    const card = component(footer, "SessionCard");
    assert.equal(button(card.type(card.props), "强制回收沙盒").props.onClick, props.onStopActiveGame);
  }
});

test("未知沙盒先普通重核，弹窗默认不勾选且仅提交用户选择的候选 ID", async (t) => {
  const ui = createUi();
  const { tauriClient } = ui.read("api/tauriClient");
  const calls = [];
  let session = { phase: "stopUnconfirmed", gameId: "A", sandboxId: "", recoveryCandidateIds: ["甲", "乙"] };
  tauriClient.getActiveSession = async () => session;
  tauriClient.stopActiveGame = async ids => {
    calls.push(ids);
    if (!ids) throw new Error("归属待核对");
    session = null;
  };
  const app = mountApp(t, ui);
  app("Sidebar");
  await flush();
  app("Sidebar").props.onStopActiveGame();
  await flush();
  assert.deepEqual(calls, [undefined]);
  const dialog = app("NativeModal");
  const boxes = nodes(dialog, node => node.props.type === "checkbox");
  assert.deepEqual(boxes.map(node => node.props.value), ["甲", "乙"]);
  assert.ok(boxes.every(({ props }) => !props.checked && !props.defaultChecked));
  const form = nodes(dialog, node => node.type === "form")[0];
  const originalFormDataDescriptor = Object.getOwnPropertyDescriptor(globalThis, "FormData");
  t.after(() => {
    if (originalFormDataDescriptor) {
      Object.defineProperty(globalThis, "FormData", originalFormDataDescriptor);
    } else {
      delete globalThis.FormData;
    }
  });
  Object.defineProperty(globalThis, "FormData", {
    configurable: true,
    writable: true,
    value: function MockFormData(selected) {
      this.getAll = name => (name === "sandboxId" ? selected : []);
    },
  });
  const submit = selected => form.props.onSubmit({ preventDefault() {}, currentTarget: selected });
  submit([]);
  assert.equal(calls.length, 1);
  submit(["乙", "等待期间新增"]);
  await flush();
  assert.deepEqual(calls, [undefined, ["乙"]]);
  assert.equal(app("NativeModal"), undefined);
});

test("侧栏默认展开，收起与展开均写入偏好并在新窗口读回", (t) => {
  const key = "galvault.sidebarCollapsed";
  const values = new Map();
  const ui = createUi();
  ui.window.localStorage = {
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, value),
  };
  const checkSidebar = mountSidebar(t, ui);
  checkSidebar(false).onClick();
  assert.equal(values.get(key), "true");
  checkSidebar(true);
  const reopened = mountSidebar(t, ui);
  reopened(true).onClick();
  assert.equal(values.get(key), "false");
  reopened(false);
  mountSidebar(t, ui)(false);
  values.set(key, "invalid");
  mountSidebar(t, ui)(false);
});

test("侧栏在存储缺失、访问拒绝或读写抛错时仍可在当前窗口切换", (t) => {
  const denied = () => { throw new Error("存储受限"); };
  for (const storage of [{ value: undefined }, { get: denied }, { value: { getItem: denied, setItem: denied } }]) {
    const ui = createUi();
    Object.defineProperty(ui.window, "localStorage", storage);
    const checkSidebar = mountSidebar(t, ui);
    checkSidebar(false).onClick();
    checkSidebar(true).onClick();
    checkSidebar(false);
  }
});

test("顶栏四项筛选逐项计数，折叠保留圆点，重置恢复默认排序并保留搜索词", async (t) => {
  const ui = createUi();
  const app = mountApp(t, ui);
  const bar = ui.mount(ui.read("components/TopBar").TopBar);
  const render = () => bar.render(app("TopBar").props);
  const top = render();
  const [search] = nodes(top, (node) => node.props.type === "search");
  assert.equal(search.props.accessKey, "s");
  assert.equal(textOf(nodes(top, (node) => node.props.htmlFor === search.props.id)[0]), "查找(S)");
  assert.equal(component(top, "TitleStrip").props.icon.type, ui.read("components/Win98Icons").Win98BrandIcon);
  const check = (count, open = true) => {
    const root = render();
    const trigger = button(root, count ? "筛选，已启用 " + count + " 项" : "筛选");
    assert.equal(trigger.props["aria-expanded"], open);
    assert.equal(trigger.props["data-active"], count > 0);
    assert.equal(textOf(trigger), count ? "筛选" + count : "筛选");
    assert.equal(byClass(trigger, "bg-[var(--gv-accent)]").length, count ? 1 : 0);
    assert.equal(button(root, "重置筛选").props.disabled, count === 0);
    assert.equal(nodes(root, (node) => node.type === "fieldset")[0].props.disabled, !open);
    return trigger;
  };
  check(0, false).props.onClick();
  await flush();
  const change = (field, value) => field.props.onChange({ currentTarget: { value } });
  const select = (label) => nodes(render(), (node) => node.type === "label" && textOf(node).startsWith(label))
    .flatMap((node) => nodes(node, (child) => child.type === "select"))[0];
  change(nodes(render(), (node) => node.props.type === "search")[0], "GV-");
  check(0);
  button(render(), "仅看收藏").props.onClick();
  check(1);
  change(select("游玩进度"), "playing");
  check(2);
  const { tag } = app("TopBar").props.tagStats[0];
  const tags = byClass(render(), "gv-tag-strip")[0];
  nodes(tags, (node) => node.type === "button" && node.key === tag)[0].props.onClick();
  check(3);
  change(select("排序"), "title");
  check(4).props.onClick();
  check(4, false).props.onClick();
  button(render(), "重置筛选").props.onClick();
  check(0);
  const { searchQuery, onlyFavorites, selectedTag, playStatusFilter, shelfSort } = app("TopBar").props;
  assert.deepEqual([searchQuery, onlyFavorites, selectedTag, playStatusFilter, shelfSort],
    ["GV-", false, null, "all", "lastPlayed"]);
});

async function openDrawer(t) {
  const ui = createUi();
  const app = mountApp(t, ui);
  app("TopBar");
  await flush();
  const deck = app("FlatControlDeck").props;
  deck.onOpenDetailDrawer(deck.game.gameId);
  const element = app("GameDetailDrawer");
  const drawer = mountDrawer(ui, element);
  t.after(drawer.unmount);
  const game = { ...element.props.game, securityStatus: { kind: "clean" } };
  const render = (patch) => drawer.render({ ...element.props, game, alertsForGame: [], ...patch });
  return { ui, game, render };
}

test("抽屉三个页签与内容一一对应，默认选中启动与隔离", async (t) => {
  const { ui, render } = await openDrawer(t);
  const { DRAWER_TABS } = ui.read("utils/drawerTabs");
  assert.deepEqual(DRAWER_TABS, [
    { id: "launch", label: "启动与隔离" },
    { id: "saves", label: "存档与安全" },
    { id: "archive", label: "档案与截图" },
  ]);
  const root = render();
  const tabs = byRole(root, "tab");
  assert.deepEqual(tabs.map(textOf), DRAWER_TABS.map((tab) => tab.label));
  assert.deepEqual(tabs.map((tab) => tab.props["aria-selected"]), [true, false, false]);
  assert.deepEqual(byRole(root, "tabpanel").map((panel) => panel.props.hidden), [false, true, true]);
  for (const [index, tab] of tabs.entries()) {
    tab.props.onClick();
    const visible = byRole(render(), "tabpanel").filter((panel) => !panel.props.hidden);
    assert.equal(visible.length, 1);
    assert.equal(visible[0].props.id, tab.props["aria-controls"]);
    assert.equal(visible[0].props["aria-labelledby"], tab.props.id);
    assert.match(textOf(visible[0]), [/隔离策略/, /存档快照时光机/, /档案与标签/][index]);
  }
});

test("哨兵红标或未解决告警只点亮存档与安全，已解决告警不点亮", async (t) => {
  const { game, render } = await openDrawer(t);
  const alert = { gameId: game.gameId, entries: [], resolved: false };
  const notices = (props) => byRole(render(props), "tab").map((tab) =>
    byClass(tab, "bg-[var(--gv-alert-dot)]").map((dot) => dot.props.title));
  const red = [[], ["有待处理的安全告警"], []];
  assert.deepEqual(notices({ game: { ...game, securityStatus: { kind: "suspiciousAlert", count: 1 } } }), red);
  assert.deepEqual(notices({ alertsForGame: [alert] }), red);
  assert.deepEqual(notices({ alertsForGame: [{ ...alert, resolved: true }] }), [[], [], []]);
});

test("抽屉左右键首尾循环，Home / End 同步选中页与焦点，其他按键放行", async (t) => {
  const { ui, render } = await openDrawer(t);
  const { drawerTabForKey } = ui.read("utils/drawerTabs");
  const tabs = () => byRole(render(), "tab");
  let focused;
  ui.window.document.getElementById = (id) => ({ focus: () => { focused = id; } });
  for (const [key, expected] of [
    ["ArrowLeft", "archive"], ["ArrowRight", "launch"], ["ArrowRight", "saves"],
    ["End", "archive"], ["ArrowLeft", "saves"], ["Home", "launch"], ["Tab", null],
  ]) {
    const current = tabs().find((tab) => tab.props["aria-selected"]);
    assert.equal(drawerTabForKey(current.key, key), expected);
    let prevented = false;
    focused = undefined;
    current.props.onKeyDown({ key, preventDefault: () => { prevented = true; } });
    assert.equal(prevented, expected !== null);
    const after = tabs();
    const target = after.find((tab) => tab.key === (expected ?? current.key));
    assert.equal(focused, expected ? target.props.id : undefined);
    assert.deepEqual(after.filter((tab) => tab.props["aria-selected"]), [target]);
    assert.deepEqual(after.filter((tab) => tab.props.tabIndex === 0), [target]);
  }
});

function themePreview(dark) {
  const ui = createUi();
  const media = new EventTarget();
  media.matches = dark;
  ui.window.matchMedia = (query) => {
    assert.equal(query, "(prefers-color-scheme: dark)");
    return media;
  };
  const changeSystem = (matches) => {
    media.matches = matches;
    media.dispatchEvent(new Event("change"));
  };
  const { tauriClient } = ui.read("api/tauriClient");
  return { ui, tauriClient, changeSystem, dataset: ui.window.document.documentElement.dataset };
}

test("预览任务栏策略默认开启，显式开关往返保存，旧设置缺字段时恢复开启", async () => {
  const { tauriClient } = themePreview(false);
  const initial = await tauriClient.getAppSettings();
  assert.equal(initial.autoHideSandboxTaskbar, true);
  for (const next of [false, true, false]) {
    const saved = await tauriClient.updateAppSettings({ ...initial, autoHideSandboxTaskbar: next });
    assert.equal(saved.autoHideSandboxTaskbar, next);
    assert.equal((await tauriClient.getAppSettings()).autoHideSandboxTaskbar, next);
  }
  const legacy = { ...initial };
  delete legacy.autoHideSandboxTaskbar;
  assert.equal((await tauriClient.updateAppSettings(legacy)).autoHideSandboxTaskbar, true);
  assert.deepEqual(await tauriClient.getAppSettings(), initial);
});

test("全局设置任务栏复选框仅提交目标字段，读设置和切换保险库期间禁用", async (t) => {
  const { ui, tauriClient } = themePreview(false);
  const view = ui.mount(ui.read("components/SettingsView").SettingsView);
  t.after(view.unmount);
  const settings = await tauriClient.getAppSettings();
  const patches = [];
  const checkbox = (overrides) => {
    const root = view.render({
      settings, settingsLoaded: true, switchingVault: false,
      onSaveSettings: (patch) => patches.push(patch), ...overrides,
    });
    const label = nodes(root, node => node.type === "label" && textOf(node) === "启动游戏时自动隐藏沙盒任务栏")[0];
    return nodes(label, node => node.type === "input" && node.props.type === "checkbox")[0].props;
  };
  assert.equal(checkbox({ settingsLoaded: false }).disabled, true);
  assert.equal(checkbox({ switchingVault: true }).disabled, true);
  for (const checked of [false, true]) {
    const field = checkbox({ settings: { ...settings, autoHideSandboxTaskbar: !checked } });
    assert.equal(field.disabled, false);
    assert.equal(field.checked, !checked);
    field.onChange({ target: { checked } });
  }
  assert.deepEqual(patches, [{ autoHideSandboxTaskbar: false }, { autoHideSandboxTaskbar: true }]);
});

test("任务栏开关经应用保存后，状态栏中格与预览设置同步", async (t) => {
  const { ui, tauriClient } = themePreview(false);
  const app = ui.mount(ui.read("App").App);
  const view = ui.mount(ui.read("components/SettingsView").SettingsView);
  t.after(app.unmount);
  t.after(view.unmount);
  component(app.render(), "Sidebar").props.onSelectNav("settings");
  await flush();

  const checkbox = () => {
    const root = view.render(component(app.render(), "SettingsView").props);
    return nodes(root, node => node.props.name === "autoHideSandboxTaskbar")[0].props;
  };
  const policy = () => textOf(byClass(byClass(app.render(), "gv-statusbar")[0], "w98-cell")[1]);
  assert.match(policy(), /任务栏自动隐藏/);
  for (const checked of [false, true]) {
    checkbox().onChange({ target: { checked } });
    await flush();
    assert.equal((await tauriClient.getAppSettings()).autoHideSandboxTaskbar, checked);
    assert.equal(checkbox().checked, checked);
    assert.match(policy(), checked ? /任务栏自动隐藏/ : /任务栏保持原状/);
  }
});

test("首次挂载与预览设置默认跟随系统，明暗实时切换，卸载后解除监听", async () => {
  const { ui, tauriClient, changeSystem, dataset } = themePreview(true);
  assert.equal((await tauriClient.getAppSettings()).themeMode, "system");
  const app = ui.mount(ui.read("App").App);
  assert.equal(component(app.render(), "TopBar").props.themeMode, "system");
  assert.equal(dataset.theme, "dark");
  await flush();
  assert.equal(component(app.render(), "TopBar").props.themeMode, "system");
  changeSystem(false);
  assert.equal(dataset.theme, "light");
  app.unmount();
  changeSystem(true);
  assert.equal(dataset.theme, "light");
});

test("顶栏主题按钮按跟随系统、深色、浅色、跟随系统循环写回并恢复监听", async (t) => {
  const { ui, tauriClient, changeSystem, dataset } = themePreview(false);
  const app = mountApp(t, ui);
  const bar = ui.mount(ui.read("components/TopBar").TopBar);
  const actions = ui.mount(ui.read("components/WindowTitleBar").WindowActions);
  const themeButton = (label) => {
    const top = bar.render(app("TopBar").props);
    const root = actions.render(component(top, "WindowActions").props);
    return button(root, "主题：" + label + "，点击切换");
  };
  assert.equal(themeButton("跟随系统").props.disabled, true);
  await flush();
  for (const [label, next, resolved] of [
    ["跟随系统", "dark", "dark"], ["深色", "light", "light"], ["浅色", "system", "light"],
  ]) {
    const toggle = themeButton(label);
    assert.equal(toggle.props.disabled, false);
    toggle.props.onClick();
    await flush();
    assert.equal((await tauriClient.getAppSettings()).themeMode, next);
    assert.equal(app("TopBar").props.themeMode, next);
    assert.equal(dataset.theme, resolved);
  }
  changeSystem(true);
  assert.equal(dataset.theme, "dark");
});

for (const mode of ["dark", "light"]) {
  test("老配置显式 " + mode + " 在启动和系统外观改变后保持不变", async (t) => {
    const { ui, tauriClient, changeSystem, dataset } = themePreview(mode !== "dark");
    await tauriClient.updateAppSettings({ ...await tauriClient.getAppSettings(), themeMode: mode });
    const app = mountApp(t, ui);
    app("TopBar");
    await flush();
    assert.equal(app("TopBar").props.themeMode, mode);
    assert.equal(dataset.theme, mode);
    changeSystem(true);
    assert.equal(dataset.theme, mode);
    changeSystem(false);
    assert.equal(dataset.theme, mode);
    assert.equal((await tauriClient.getAppSettings()).themeMode, mode);
  });
}

const vaultPath = "C:\\GalVault-UI-Test";
const game = {
  gameId: "case-a", title: "测试游戏", serialCode: "GV-001", securityStatus: { kind: "clean" },
  coverImagePath: null, iconPngBase64: null, themeColorHex: "#abc",
};

// 展开盒内子组件，避免只检查舞台本身而漏掉封套或状态灯里新增的控件。
function expand(ui, node) {
  if (Array.isArray(node)) return node.map((child) => expand(ui, child));
  if (!node?.props) return node;
  if (typeof node.type === "function") return expand(ui, ui.mount(node.type).render(node.props));
  return { ...node, props: { ...node.props, children: expand(ui, node.props.children) } };
}

test("3D 盒体六面及封套内零操作按钮，舞台只保留左右翻页", () => {
  const ui = createUi();
  const stage = ui.mount(ui.read("components/Shelf3DStage").Shelf3DStage);
  const games = ["left", "center", "right"].map((gameId) => ({ ...game, gameId }));
  const selected = [];
  const root = expand(ui, stage.render({
    games, vaultPath, coverVersions: new Map(), focusedIndex: 1,
    onSelectIndex: (index) => selected.push(index),
  }));
  const cards = nodes(root, (node) => node.props["data-shelf-item"]);
  assert.equal(cards.length, 3);
  for (const card of cards) {
    assert.equal(card.props.role, "button");
    const inside = card.props.children;
    assert.equal(nodes(inside, (node) => node.type === "button" || node.props.role === "button").length, 0);
    for (const face of ["front", "back", "spine", "right", "top", "bottom"]) {
      assert.equal(byClass(inside, "gv-box-face-" + face).length, 1);
    }
  }
  const arrows = nodes(root, (node) => node.type === "button" ||
    (node.props.role === "button" && !node.props["data-shelf-item"]));
  assert.deepEqual(arrows.map((node) => node.props["aria-label"]), ["聚焦上一部游戏", "聚焦下一部游戏"]);
  for (const arrow of arrows) arrow.props.onClick();
  assert.deepEqual(selected, [0, 2]);
});

function mountStage(t, order = "ABC") {
  const ui = createUi();
  const stage = ui.mount(ui.read("components/Shelf3DStage").Shelf3DStage);
  t.after(stage.unmount);
  const games = [...order].map((gameId) => ({ ...game, gameId }));
  const slots = new Map(games.map(({ gameId }) => [gameId, { ownerDocument: ui.window.document }]));
  let focusedIndex = order.indexOf("A");
  const selected = [];
  const launched = [];
  const render = () => stage.render({
    games, vaultPath, coverVersions: new Map(), focusedIndex,
    onSelectIndex(index) {
      if (index === focusedIndex) return;
      focusedIndex = index;
      selected.push(games[index].gameId);
    },
    onLaunchGame(id) {
      assert.equal(games[focusedIndex].gameId, id);
      launched.push(id);
    },
  });

  // 每击重新渲染并独立指定落点。模拟按下默认聚焦先于 click，以及捕获阶段阻止目标回调。
  const click = (hit, timeStamp, patch) => {
    const root = render();
    const card = nodes(root, (node) => node.props["data-shelf-item"] === hit)[0];
    const target = card ?? (hit === null ? root : button(root, hit));
    assert.ok(target);
    const slot = slots.get(hit);
    if (slot) slot.focus = () => {
      if (slot.ownerDocument.activeElement === slot) return;
      slot.ownerDocument.activeElement = slot;
      root.props.onFocusCapture?.();
      card.props.onFocus();
    };
    let prevented = false;
    let stopped = false;
    const event = {
      timeStamp, clientX: 320, clientY: 180, button: 0, detail: 1, ...patch,
      target: { closest: (selector) => selector === "button" && target.type === "button" ? target : null },
      currentTarget: slot ?? target,
      preventDefault() { prevented = true; },
      stopPropagation() { stopped = true; },
    };
    if (event.detail > 0) {
      target.props.onMouseDown?.(event);
      if (!prevented) slot?.focus();
    }
    root.props.onClickCapture?.(event);
    if (!stopped) target.props.onClick?.(event);
    if (event.detail === 2) target.props.onDoubleClick?.(event);
  };
  return { click, render, selected, launched };
}

test("3D 左右侧盒移开后，原地第二击落在空白或滑入的 C 都只启动 B，途中不选 C", (t) => {
  for (const order of ["ABC", "CBA"]) {
    for (const hit of [null, "C"]) {
      const { click, selected, launched } = mountStage(t, order);
      click("B", 100);
      assert.deepEqual(selected, ["B"]);
      assert.deepEqual(launched, []);
      click(hit, 250);
      assert.deepEqual(launched, ["B"]);
      assert.deepEqual(selected, ["B"]);
      click("C", 550);
      assert.deepEqual(selected, ["B", "C"]);
      assert.deepEqual(launched, ["B"]);
    }
  }
});

test("3D 第二击仍在原盒，420ms 和 12px 边界内收到原生双击也只启动一次", (t) => {
  for (const id of ["A", "B"]) {
    const { click, launched } = mountStage(t);
    click(id, 100);
    click(id, 520, { clientY: 192, detail: 2 });
    assert.deepEqual(launched, [id]);
  }
});

test("3D 左右翻页按钮连点逐次翻页并中断盒体双击", (t) => {
  const { click, selected, launched } = mountStage(t, "ABCD");
  click("B", 100);
  click("聚焦下一部游戏", 150);
  click("聚焦下一部游戏", 200, { detail: 2 });
  click("聚焦上一部游戏", 250);
  click("聚焦上一部游戏", 300, { detail: 2 });
  click("C", 350);
  assert.deepEqual(selected, ["B", "C", "D", "C", "B", "C"]);
  assert.deepEqual(launched, []);
});

test("3D 第二击超过 420ms 或距离超过 12px 时正常选中新盒", (t) => {
  for (const [time, patch] of [[521, {}], [200, { clientX: 333 }]]) {
    const { click, selected, launched } = mountStage(t);
    click("B", 100);
    click("C", time, patch);
    assert.deepEqual(selected, ["B", "C"]);
    assert.deepEqual(launched, []);
  }
});

test("3D 键盘点击、Tab 和滚轮会中断双击，下一击只选中新盒", (t) => {
  for (const interrupt of [
    ({ click }) => click("B", 150, { detail: 0 }),
    ({ render }) => render().props.onKeyDownCapture?.({ key: "Tab" }),
    ({ render }) => render().props.onWheel({ deltaX: 0, deltaY: 1 }),
  ]) {
    const stage = mountStage(t);
    stage.click("B", 100);
    interrupt(stage);
    stage.click("C", 200);
    assert.deepEqual(stage.selected, ["B", "C"]);
    assert.deepEqual(stage.launched, []);
  }
});

test("3D 书架只有运行中的游戏亮出转盘标记，补丁和回收阶段不触发", () => {
  const ui = createUi();
  const stage = ui.mount(ui.read("components/Shelf3DStage").Shelf3DStage);
  const games = [game, { ...game, gameId: "case-b" }];
  const running = (taskKind, phase) => {
    const root = stage.render({
      games, vaultPath, coverVersions: new Map(), focusedIndex: 0,
      activeSession: { gameId: game.gameId, taskKind, phase },
    });
    return byClass(root, "gv-box-slot").map((card) => card.props["data-running"]);
  };
  assert.deepEqual(running("game", "running"), [true, false]);
  assert.deepEqual(running("game", "stopping"), [false, false]);
  assert.deepEqual(running("patchGame", "running"), [false, false]);
});

function mountArtwork(overrides) {
  const ui = createUi(undefined, { convertFileSrc: (path, protocol) => protocol + "://test/" + path });
  ui.window.__TAURI_INTERNALS__ = {};
  const artwork = ui.mount(ui.read("components/BoxCoverArtwork").BoxCoverArtwork);
  return (coverVersion = 0) => {
    const root = artwork.render({ game: { ...game, ...overrides }, variant: "stage", vaultPath, coverVersion });
    const paper = byClass(root, "gv-paper")[0];
    const iconWindow = byClass(paper, "gv-icon-window")[0];
    return {
      paper, iconWindow, disc: byClass(paper, "gv-disc"), stamp: byClass(root, "gv-disc-stamp")[0],
      cover: byClass(root, "object-cover")[0], icon: nodes(iconWindow, (node) => node.type === "img")[0],
    };
  };
}

const artworkSources = {
  coverImagePath: vaultPath + "\\Covers\\case-a_0123456789abcdef.png",
  iconPngBase64: "aWNvbg==",
};
const loadedIcon = { currentTarget: { naturalWidth: 32, naturalHeight: 32 } };

test("自定义封面优先，原生图标印在盘面，图片出错逐级回退到图标和纪念光盘", () => {
  const render = mountArtwork(artworkSources);
  const initial = render();
  assert.equal(initial.paper.props.hidden, false);
  assert.equal(initial.cover.props.style.opacity, 0);
  assert.equal(initial.disc.length, 1);
  initial.icon.props.onLoad(loadedIcon);
  initial.cover.props.onLoad();
  const covered = render();
  assert.equal(covered.cover.props.style.opacity, 1);
  assert.equal(covered.paper.props.hidden, true);
  assert.equal(textOf(covered.stamp), game.serialCode);
  const stampIcon = nodes(covered.stamp, (node) => node.type === "img")[0];
  assert.equal(stampIcon.props.src, "data:image/png;base64," + artworkSources.iconPngBase64);

  covered.cover.props.onError();
  const native = render();
  assert.equal(native.cover.props.style.opacity, 0);
  assert.equal(native.paper.props.hidden, false);
  assert.equal(native.iconWindow.props["data-ready"], true);
  assert.equal(native.disc.length, 0);
  assert.equal(native.stamp, undefined);
  assert.ok(native.icon.props.className.includes("object-scale-down"));

  native.icon.props.onError();
  const fallback = render();
  assert.equal(fallback.iconWindow.props["data-ready"], false);
  assert.equal(fallback.disc.length, 1);
  assert.ok(textOf(fallback.paper).includes(game.serialCode));
  assert.ok(textOf(fallback.paper).includes(game.title));
});

test("无封面时缺图与单像素占位均保留纪念光盘，有效图标加载后才替换", () => {
  const empty = mountArtwork({})();
  assert.equal(empty.cover, undefined);
  assert.equal(empty.icon, undefined);
  assert.equal(empty.disc.length, 1);
  const render = mountArtwork({ iconPngBase64: artworkSources.iconPngBase64 });
  render().icon.props.onLoad({ currentTarget: { naturalWidth: 1, naturalHeight: 1 } });
  assert.equal(render().iconWindow.props["data-ready"], false);
  assert.equal(render().disc.length, 1);
  render().icon.props.onLoad(loadedIcon);
  assert.equal(render().iconWindow.props["data-ready"], true);
  assert.equal(render().disc.length, 0);
});

test("换封面后旧图片的加载回调不能提前隐藏纸封", () => {
  const render = mountArtwork(artworkSources);
  const older = render(1).cover;
  const newer = render(2).cover;
  assert.notEqual(older.props.src, newer.props.src);
  older.props.onLoad();
  assert.equal(render(2).paper.props.hidden, false);
  newer.props.onLoad();
  assert.equal(render(2).paper.props.hidden, true);
});

test("切换任务栏自动隐藏后立即启动，等待设置保存落盘再发 launchGame", async (t) => {
  let resolveSave;
  const events = [];
  const baseSettings = {
    vaultPath: "C:\\Race-Test", themeMode: "light", shelfViewMode: "shelf3d",
    defaultGpuMode: "autoVgpu", autoHideSandboxTaskbar: true,
  };
  const ui = createUi({
    getAppSettings: async () => baseSettings,
    updateAppSettings: (next) => {
      events.push("save:start:" + next.autoHideSandboxTaskbar);
      return new Promise((resolve) => {
        resolveSave = () => {
          events.push("save:done:" + next.autoHideSandboxTaskbar);
          resolve(next);
        };
      });
    },
    getPowerGuardStatus: async () => null,
    getHostGpuStatus: async () => null,
    getActiveSession: async () => null,
    subscribeSessionUpdated: async () => () => {},
    subscribeWindowDragDrop: async () => () => {},
    subscribeRuntimeDownloadProgress: async () => () => {},
    listRuntimePackStatus: async () => [],
    listSecurityAlerts: async () => [],
    listGames: async () => [{
      gameId: "race-a", serialCode: "GV-001", title: "竞态验证", tags: [],
      exeRelativePath: "Game.exe", storageMode: { kind: "managedInVault" },
      securityStatus: { kind: "clean" }, playStatus: "unplayed", totalPlaySeconds: 0,
      lastPlayedAt: null, createdAt: "2026-12-01", isFavorite: false,
      coverImagePath: null, iconPngBase64: null, themeColorHex: null, detectedRtp: null,
      policy: {
        gpuMode: "autoVgpu", networkMode: "disabled", allowClipboard: false,
        allowAudioInput: false, allowVideoInput: false, gameDirReadOnly: false,
        useLocaleEmulator: false, autoSnapshotOnExit: true, enabledRuntimeModules: [],
        launchArgs: [], memoryMb: null, localSaveSubdirs: [],
      },
    }],
    preflightLaunchGame: async () => ({ canLaunch: true, blockingIssues: [], warnings: [] }),
    launchGame: async (id) => {
      events.push("launch:" + id);
      return { gameId: id, sandboxId: "sb-1", phase: "running", startedAt: "2026-12-01", elapsedSeconds: 0, taskKind: "game" };
    },
  });
  const app = mountApp(t, ui);
  app("TopBar");
  await flush();
  app("Sidebar").props.onSelectNav("settings");
  app("SettingsView").props.onSaveSettings({ autoHideSandboxTaskbar: false });
  app("Sidebar").props.onSelectNav("shelf");
  const launching = app("FlatControlDeck").props.onLaunchGame("race-a");
  await flush();
  assert.deepEqual(events, ["save:start:false"]);
  resolveSave();
  await launching;
  await flush();
  assert.deepEqual(events, ["save:start:false", "save:done:false", "launch:race-a"]);
});

test("设置写入期间 A 进入 ready 后切到 B 启动，仅启动 B 且取消 A", async (t) => {
  let resolveSave;
  const launches = [];
  const baseSettings = {
    vaultPath: "C:\\Race-AB", themeMode: "light", shelfViewMode: "list",
    defaultGpuMode: "autoVgpu", autoHideSandboxTaskbar: true,
  };
  const makeGame = (id, title) => ({
    gameId: id, serialCode: id, title, tags: [], exeRelativePath: "Game.exe",
    storageMode: { kind: "managedInVault" }, securityStatus: { kind: "clean" },
    playStatus: "unplayed", totalPlaySeconds: 0, lastPlayedAt: null, createdAt: "2026-12-01",
    isFavorite: false, coverImagePath: null, iconPngBase64: null, themeColorHex: null, detectedRtp: null,
    policy: {
      gpuMode: "autoVgpu", networkMode: "disabled", allowClipboard: false,
      allowAudioInput: false, allowVideoInput: false, gameDirReadOnly: false,
      useLocaleEmulator: false, autoSnapshotOnExit: true, enabledRuntimeModules: [],
      launchArgs: [], memoryMb: null, localSaveSubdirs: [],
    },
  });
  const ui = createUi({
    getAppSettings: async () => baseSettings,
    updateAppSettings: (next) => new Promise((resolve) => { resolveSave = () => resolve(next); }),
    getPowerGuardStatus: async () => null,
    getHostGpuStatus: async () => null,
    getActiveSession: async () => null,
    subscribeSessionUpdated: async () => () => {},
    subscribeWindowDragDrop: async () => () => {},
    subscribeRuntimeDownloadProgress: async () => () => {},
    listRuntimePackStatus: async () => [],
    listSecurityAlerts: async () => [],
    listGames: async () => [makeGame("A", "甲"), makeGame("B", "乙")],
    preflightLaunchGame: async () => ({ canLaunch: true, blockingIssues: [], warnings: [] }),
    launchGame: async (id) => {
      launches.push(id);
      return { gameId: id, sandboxId: "sb-" + id, phase: "running", startedAt: "2026-12-01", elapsedSeconds: 0, taskKind: "game" };
    },
  });
  const app = mountApp(t, ui);
  app("TopBar");
  await flush();
  app("Sidebar").props.onSelectNav("settings");
  app("SettingsView").props.onSaveSettings({ autoHideSandboxTaskbar: false });
  app("Sidebar").props.onSelectNav("shelf");
  const list = () => {
    const el = app("ShelfListView");
    return el.type(el.props);
  };
  const rows = () => nodes(list(), (n) => n.type === "tr" && Boolean(n.key));
  const launchA = button(rows()[0], "启动").props.onClick();
  await flush();
  const launchB = button(rows()[1], "启动").props.onClick();
  await flush();
  assert.deepEqual(launches, []);
  resolveSave();
  await Promise.all([launchA, launchB]);
  await flush();
  assert.deepEqual(launches, ["B"]);
});

test("补丁密码框支持手动显示与隐藏，提交时立即隐藏且失败保留密码值，切源重置", async () => {
  const ui = createUi();
  const { PatchGameModal } = ui.read("components/PatchGameModal");
  const modal = ui.mount(PatchGameModal);
  let rejectApply;
  const props = {
    game: { gameId: "g1", title: "测试" }, unavailableReason: null, previousCandidates: null,
    onApply: () => new Promise((_, reject) => { rejectApply = reject; }),
    onReviewMainExe() {}, onOpenSecurity() {}, onClose() {},
  };
  const render = () => modal.render(props);
  const sourceInput = () => nodes(render(), (n) => n.type === "input" && n.props.autoFocus)[0];
  const passwordInput = () => nodes(render(), (n) => n.props.name === "archivePassword")[0];
  sourceInput().props.onChange({ target: { value: "patch.7z" } });
  passwordInput().props.onChange({ target: { value: "secret123" } });
  assert.equal(passwordInput().props.type, "password");
  button(render(), "显示解压密码").props.onClick();
  assert.equal(passwordInput().props.type, "text");
  const form = nodes(render(), (n) => n.type === "form")[0];
  const submitting = form.props.onSubmit({ preventDefault() {} });
  // 提交执行期间立即隐藏明文密码。
  assert.equal(passwordInput().props.type, "password");
  rejectApply(new Error("本层密码错误"));
  await submitting;
  // 提交失败后仍保持隐藏，但保留已输入密码供修改重试。
  assert.equal(passwordInput().props.type, "password");
  assert.equal(passwordInput().props.value, "secret123");
  button(render(), "显示解压密码").props.onClick();
  assert.equal(passwordInput().props.type, "text");
  sourceInput().props.onChange({ target: { value: "patch2.zip" } });
  assert.equal(passwordInput().props.type, "password");
  assert.equal(passwordInput().props.value, "");
  modal.unmount();
});
