import assert from "node:assert/strict";
import test from "node:test";
import { button, component, createUi, flush, mountDrawer, nodes, textOf } from "./uiHarness.mjs";

const webGL = ["--no-sandbox", "--in-process-gpu", "--use-gl=angle", "--use-angle=d3d11", "--ignore-gpu-blocklist"];
const complete = "补全 WebGL 兼容参数";
const risk = (root) => nodes(root, (node) =>
  node.props.role === "alert" && textOf(node).includes("安全风险"))[0];

async function openImport(t, path) {
  const ui = createUi();
  ui.window.setTimeout = queueMicrotask;
  const { previewMock } = ui.read("api/previewMock");
  const modal = ui.mount(ui.read("components/ImportGameModal").ImportGameModal);
  t.after(modal.unmount);
  const requests = [];
  const props = {
    source: { generation: 1, path }, vaultPath: "C:\\TestVault",
    defaultGpuMode: "softwareOnly", recommendedGpuMode: "autoVgpu",
    onOperationBusy() {}, onNotify() {}, onClose() {},
    onScanFolder: previewMock.scanFolderCandidates,
    onStageIsolatedImport: previewMock.stageIsolatedImport,
    onConfirmImport: async (req) => requests.push(req),
    onFinalizeIsolatedImport: async (req) => requests.push(req),
  };
  const render = () => modal.render(props);
  const field = (name) => nodes(render(), (node) => node.props.name === name)[0].props;
  const submit = (index = -1) => nodes(render(), (node) => node.type === "form").at(index)
    .props.onSubmit({ preventDefault() {} });
  render();
  await flush();
  if (path.endsWith(".zip")) await submit(0);
  return { render, field, submit, requests, apply: () => button(render(), "一键应用推荐配置").props.onClick() };
}

test("目录导入切到联网立即告警，推荐保留已有危险参数，同源重扫保留配置", async (t) => {
  const { render, field, submit, requests, apply } = await openImport(t, "C:\\Samples\\Electron");
  assert.match(textOf(render()), /Electron \(Chromium\)/);
  assert.ok(textOf(render()).includes(webGL.join(" ")));
  field("launchArgs").onChange({ target: { value: "--use-gl=desktop" } });
  assert.doesNotMatch(textOf(render()), /--use-gl=angle/);
  field("launchArgs").onChange({ target: { value: "--custom=one two\n" } });
  apply();
  apply();
  const args = ["--custom=one two", ...webGL];
  assert.equal(field("launchArgs").value, args.join("\n"));
  assert.equal(field("memoryMb").value, "8192");
  assert.equal(field("enableVgpu").checked, false);
  assert.equal(field("networkEnabled").checked, false);
  assert.equal(risk(render()), undefined);
  await submit();
  assert.equal(requests[0].detectedEngine, "electron");
  assert.deepEqual(requests[0].policy.launchArgs, args);
  assert.equal(requests[0].policy.gpuMode, "softwareOnly");
  assert.equal(requests[0].policy.networkMode, "disabled");
  field("networkEnabled").onChange({ target: { checked: true } });
  assert.match(textOf(risk(render())), /关闭浏览器引擎内部沙盒.*默认断网沙盒.*移除相关参数或切回断网隔离/);
  apply();
  assert.equal(field("launchArgs").value, args.join("\n"));
  assert.match(textOf(render()), /仅跳过本次新增危险参数，已有参数仍生效/);
  button(render(), "清空参数").props.onClick();
  assert.equal(risk(render()), undefined);
  assert.equal(field("launchArgs").value, "");
  apply();
  assert.equal(field("launchArgs").value, webGL.slice(1).join("\n"));
  await submit(0);
  assert.equal(field("launchArgs").value, webGL.slice(1).join("\n"));
  assert.equal(field("networkEnabled").checked, true);
});

test("目录与隔离导入切换主程序后移除旧引擎建议，保留手动配置并交由宿主复检", async (t) => {
  for (const path of ["Electron", "Electron.zip"]) {
    const { render, field, submit, requests } = await openImport(t, path);
    assert.match(textOf(render()), /Electron \(Chromium\)/);
    field("launchArgs").onChange({ target: { value: "--custom" } });
    const selected = "Game\\bin\\nw.exe";
    field("exeRelativePath").onChange({ target: { value: selected } });
    assert.doesNotMatch(textOf(render()), /Electron \(Chromium\)/);
    await submit();
    assert.equal(requests[0].exeRelativePath, selected);
    assert.equal(requests[0].detectedEngine, undefined);
    assert.deepEqual(requests[0].policy.launchArgs, ["--custom"]);
  }
});

test("隔离入库联网过滤后提交四项，手工输入 GPU 进程沙盒参数仍实时告警", async (t) => {
  const { render, field, submit, requests, apply } = await openImport(t, "Electron.zip");
  field("networkEnabled").onChange({ target: { checked: true } });
  assert.match(textOf(render()), /仅跳过本次新增危险参数，已有参数仍生效/);
  apply();
  assert.equal(risk(render()), undefined);
  assert.match(textOf(render()), /仅跳过本次新增危险参数，已有参数仍生效/);
  await submit();
  assert.ok(requests[0].stagingId);
  assert.equal(requests[0].policy.gpuMode, "softwareOnly");
  assert.equal(requests[0].policy.networkMode, "enabled");
  assert.deepEqual(requests[0].policy.launchArgs, webGL.slice(1));
  field("launchArgs").onChange({ target: { value: "--DISABLE-GPU-SANDBOX=true" } });
  assert.match(risk(render()).props.className, /gv-alert/);
  field("networkEnabled").onChange({ target: { checked: false } });
  assert.equal(risk(render()), undefined);
});

test("导入合并提示截断，手工超限草稿不被覆盖或提交", async (t) => {
  const { render, field, submit, requests, apply } = await openImport(t, "Electron");
  const args = Array.from({ length: 31 }, (_, i) => "--opt" + i);
  field("launchArgs").onChange({ target: { value: args.join("\n") } });
  apply();
  assert.match(textOf(render()), /部分推荐项未添加/);
  assert.equal(field("launchArgs").value, [...args, "--no-sandbox"].join("\n"));
  const invalid = "x".repeat(513);
  field("launchArgs").onChange({ target: { value: invalid } });
  apply();
  await submit();
  assert.equal(field("launchArgs").value, invalid);
  assert.match(textOf(render()), /不能超过 512/);
  assert.equal(requests.length, 0);
});

async function openDrawer(t) {
  const ui = createUi();
  const { previewMock } = ui.read("api/previewMock");
  const game = (await previewMock.listGames())[0];
  game.detectedEngine = "electron";
  game.policy = ui.read("types/models").createDefaultSandboxPolicy("softwareOnly");
  const edits = [];
  const props = {
    game, activeSession: null, launchingGameId: null, vaultPath: "C:\\TestVault",
    onClose() {},
    onUpdateGame: async (_, edit) => { edits.push(edit); return game; },
  };
  const drawer = mountDrawer(ui, { type: ui.read("components/GameDetailDrawer").GameDetailDrawer, props });
  t.after(drawer.unmount);
  return { ui, game, edits, render: (changes) => drawer.render({ ...props, ...changes }) };
}

test("抽屉仅补全缺少的 WebGL 参数，点击与出队时均检查联网，已配齐和超限不会重复提交", async (t) => {
  const { game, edits, render } = await openDrawer(t);
  const existing = ["--custom", "--use-gl=desktop"];
  game.policy.launchArgs = existing;
  assert.match(textOf(render()), /Electron \(Chromium\).*手动启用 vGPU.*--in-process-gpu.*驱动重置/);
  assert.equal(button(render({ launchingGameId: game.gameId }), complete).props.disabled, true);
  for (const networkMode of ["disabled", "enabled"]) {
    game.policy = { ...game.policy, networkMode, launchArgs: existing };
    const root = render();
    if (networkMode === "enabled") assert.match(textOf(root), /仅跳过本次新增危险参数，已有参数仍生效/);
    button(root, complete).props.onClick();
    await flush();
    const edit = edits.at(-1);
    const safe = [...existing, "--in-process-gpu", "--use-angle=d3d11", "--ignore-gpu-blocklist"];
    const expected = networkMode === "enabled" ? safe : [...existing, "--no-sandbox", ...safe.slice(2)];
    assert.deepEqual(edit(game), { policy: { launchArgs: expected } });
    const next = { ...game.policy, networkMode: networkMode === "enabled" ? "disabled" : "enabled" };
    assert.deepEqual(edit({ ...game, policy: next }), { policy: { launchArgs: safe } });
    game.policy.launchArgs = expected;
    assert.equal(button(render(), complete), undefined);
    assert.match(textOf(render()), /兼容参数已配齐/);
  }
  game.policy.launchArgs = Array(32).fill("--custom");
  assert.match(textOf(render()), /启动参数空间不足/);
  assert.equal(button(render(), complete), undefined);
  assert.equal(edits.length, 2);
});

test("非 Electron 游戏也对联网时已保存和编辑中的危险参数即时告警", async (t) => {
  const { ui, game, render } = await openDrawer(t);
  game.detectedEngine = "renPy";
  assert.match(textOf(render()), /Ren'Py/);
  assert.equal(button(render(), complete), undefined);
  const form = ui.mount(component(render(), "GameStartupSettings").type);
  t.after(form.unmount);
  const advanced = () => form.render(component(render(), "GameStartupSettings").props);
  const input = (value) => nodes(advanced(), (node) => node.props.placeholder === "例如 -windowed")[0]
    .props.onChange({ target: { value } });
  for (const arg of ["--no-sandbox", "--NO-SANDBOX", "--disable-gpu-sandbox", "--DiSaBlE-GPU-Sandbox=true"]) {
    game.policy.launchArgs = [arg];
    game.policy.networkMode = "disabled";
    assert.equal(risk(render()), undefined);
    game.policy.networkMode = "enabled";
    assert.match(textOf(risk(render())), /移除相关参数或切回断网隔离/);
    game.policy.launchArgs = [];
    assert.equal(risk(render()), undefined);
    input(arg);
    assert.match(textOf(risk(advanced())), /关闭浏览器引擎内部沙盒/);
    input(arg.split("=")[0] + "-suffix");
    assert.equal(risk(advanced()), undefined);
  }
});
