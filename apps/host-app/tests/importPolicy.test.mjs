import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";
import { createUi, flush, nodes, textOf } from "./uiHarness.mjs";

// 使用项目自带的 TypeScript 编译器，兼容 Node.js 20。
const { outputText } = ts.transpileModule(
  readFileSync(new URL("../src/types/models.ts", import.meta.url), "utf8"),
  { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }
);
const { createDefaultSandboxPolicy, createImportSandboxPolicy } = await import(
  "data:text/javascript," + encodeURIComponent(outputText)
);
const coreModules = ["vcRedistDx9", "lavFilters", "notoCjkJpFonts", "openAlSoft"];

async function mountFolderImport() {
  const api = {};
  const ui = createUi(api);
  const { ImportGameModal } = ui.read("components/ImportGameModal");
  const modal = ui.mount(ImportGameModal);
  const submitted = [];
  const props = {
    source: { generation: 1, path: "C:\\测试目录\\游戏" },
    vaultPath: "C:\\测试保险库",
    defaultGpuMode: "autoVgpu", recommendedGpuMode: "autoVgpu",
    onOperationBusy() {}, onClose() {},
    onScanFolder: async (folderPath) => ({
      folderPath, suggestedTitle: "测试游戏", exeCandidates: ["Game.exe"], detectedRtp: null,
    }),
    onConfirmImport: async (request) => submitted.push(request),
  };
  const render = () => modal.render(props);
  render();
  await flush();
  const field = (name) => nodes(render(), (node) => node.props.name === name)[0].props;
  const choose = (label) => nodes(render(), (node) =>
    node.type === "button" && textOf(node).includes(label))[0].props.onClick();
  const submit = (index) => nodes(render(), (node) => node.type === "form")[index]
    .props.onSubmit({ preventDefault() {} });
  return { api, props, render, field, choose, submit, submitted, unmount: modal.unmount };
}

test("普通目录原地引用默认只读，切回托管恢复可写，同源重扫保留手动选择", async (t) => {
  const { field, choose, submit, submitted, unmount } = await mountFolderImport();
  t.after(unmount);
  const readOnly = () => field("gameDirReadOnly").checked;
  assert.equal(readOnly(), false);
  choose("原地引用");
  assert.equal(readOnly(), true);
  choose("移入保险库托管");
  assert.equal(readOnly(), false);
  choose("原地引用");
  field("gameDirReadOnly").onChange({ target: { checked: false } });
  choose("移入保险库托管");
  choose("原地引用");
  assert.equal(readOnly(), false);
  field("gameDirReadOnly").onChange({ target: { checked: true } });
  choose("移入保险库托管");
  assert.equal(readOnly(), true);

  await submit(0);
  assert.equal(readOnly(), true);
  choose("原地引用");
  assert.equal(readOnly(), true);
  await submit(1);
  assert.equal(submitted[0].storageMode, "externalReference");
  assert.equal(submitted[0].policy.gameDirReadOnly, true);
  assert.equal(submitted[0].policy.gpuMode, "autoVgpu");
});

test("规范化同源重扫、重新浏览与拖入只更新探测和候选，换源才重置入库草稿", async (t) => {
  const { api, props, render, field, choose, submit, submitted, unmount } = await mountFolderImport();
  t.after(unmount);
  choose("原地引用");
  field("gameDirReadOnly").onChange({ target: { checked: false } });
  field("enableVgpu").onChange({ target: { checked: false } });
  field("autoSnapshotOnExit").onChange({ target: { checked: false } });
  field("networkEnabled").onChange({ target: { checked: true } });
  field("title").onChange({ target: { value: "自定标题" } });
  field("tags").onChange({ target: { value: "自定标签" } });
  field("memoryMb").onChange({ target: { value: "4096" } });
  field("sourcePath").onChange({ target: { value: '  "c:/测试目录/其他/..//游戏/./"  ' } });
  props.onScanFolder = async folderPath => ({
    folderPath, suggestedTitle: "新探测标题", exeCandidates: ["Start.exe", "Game.exe"], detectedRtp: "rpgMakerXp",
  });
  await submit(0);
  assert.match(textOf(render()), /识别到老版引擎特征/);
  assert.equal(field("exeRelativePath").value, "Game.exe");
  assert.ok(textOf(render()).includes("Start.exe"));
  api.pickFolderDialog = async () => "C:\\测试目录\\游戏";
  choose("浏览文件夹");
  await flush();
  props.source = { generation: 2, path: "C:\\测试目录\\游戏\\" };
  render();
  await flush();
  await submit(1);
  const [draft] = submitted;
  assert.equal(draft.storageMode, "externalReference");
  assert.equal(draft.policy.gameDirReadOnly, false);
  assert.equal(draft.policy.gpuMode, "softwareOnly");
  assert.equal(draft.policy.networkMode, "enabled");
  assert.equal(draft.policy.autoSnapshotOnExit, false);
  assert.equal(draft.policy.memoryMb, 4096);
  assert.equal(draft.title, "自定标题");
  assert.deepEqual(draft.tags, ["自定标签"]);
  assert.deepEqual(draft.policy.enabledRuntimeModules, coreModules);

  field("sourcePath").onChange({ target: { value: "C:\\测试目录\\另一部游戏" } });
  assert.equal(nodes(render(), node => node.type === "form").length, 1);
  await submit(0);
  await submit(1);
  const [, next] = submitted;
  assert.equal(next.storageMode, "managedInVault");
  assert.equal(next.policy.gpuMode, "autoVgpu");
  assert.equal(next.policy.networkMode, "disabled");
  assert.equal(next.policy.autoSnapshotOnExit, true);
  assert.equal(next.policy.memoryMb, null);
  assert.equal(next.title, "新探测标题");
  assert.equal(next.exeRelativePath, "Start.exe");
  assert.equal(next.tags, undefined);
});

test("同源重扫失败禁止提交旧结果，重试后替换已消失的候选并保留策略", async t => {
  const { props, render, field, choose, submit, submitted, unmount } = await mountFolderImport();
  t.after(unmount);
  choose("原地引用");
  field("enableVgpu").onChange({ target: { checked: false } });
  props.onScanFolder = async () => { throw new Error("目录暂不可读"); };
  await submit(0);
  assert.match(textOf(render()), /目录暂不可读/);
  assert.equal(nodes(render(), node => node.type === "form").length, 1);
  props.onScanFolder = async folderPath => ({ folderPath, exeCandidates: ["New.exe"], detectedRtp: null });
  await submit(0);
  await submit(1);
  assert.equal(submitted[0].exeRelativePath, "New.exe");
  assert.equal(submitted[0].storageMode, "externalReference");
  assert.equal(submitted[0].policy.gpuMode, "softwareOnly");
});

test("导入策略区醒目提示不信任来源应只读并改用软渲染，说明同目录存档例外", async (t) => {
  const { render, unmount } = await mountFolderImport();
  t.after(unmount);
  const note = nodes(render(), (node) => node.props.role === "note" && textOf(node).includes("安全建议"))[0];
  assert.match(note.props.className, /gv-warning/);
  assert.match(textOf(note), /不信任来源.*开启「游戏本体只读挂载」.*关闭 vGPU.*纯 CPU 软渲染/);
  assert.match(textOf(note), /老游戏.*同目录.*存档.*按需关闭本体只读/);
});

test("新导入默认选择四项基础运行库，通用策略仍使用空列表", () => {
  assert.deepEqual(createImportSandboxPolicy().enabledRuntimeModules, coreModules);
  assert.equal(createImportSandboxPolicy().gpuMode, "softwareOnly");
  assert.deepEqual(createDefaultSandboxPolicy().enabledRuntimeModules, []);
});

test("提交保留任意单项或全部取消的选择", () => {
  for (const excluded of coreModules) {
    const selected = coreModules.filter((id) => id !== excluded);
    assert.deepEqual(createImportSandboxPolicy("softwareOnly", selected).enabledRuntimeModules, selected);
  }
  assert.deepEqual(createImportSandboxPolicy("autoVgpu", []).enabledRuntimeModules, []);
});

test("新沙盒字段采用 Rust 缺省值，数组独立分配", () => {
  const policy = createDefaultSandboxPolicy();
  assert.deepEqual(policy.launchArgs, []);
  assert.equal(policy.memoryMb, null);
  assert.deepEqual(policy.localSaveSubdirs, []);
  policy.launchArgs.push("-windowed");
  policy.localSaveSubdirs.push("Save");
  const next = createImportSandboxPolicy();
  assert.deepEqual(next.launchArgs, []);
  assert.equal(next.memoryMb, null);
  assert.deepEqual(next.localSaveSubdirs, []);
});
