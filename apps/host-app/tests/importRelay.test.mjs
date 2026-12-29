import assert from "node:assert/strict";
import test from "node:test";
import { button, createUi, flush, nodes, textOf } from "./uiHarness.mjs";

const stage = "送入断网沙盒安全拆包";
const extract = "继续在断网沙盒内解压";
const install = "在断网沙盒内运行安装向导";
const finalize = "确认入库并上架";
const expand = "发现内层归档 / 安装程序，需要继续在沙盒内拆包或安装？";

// 挂载实际弹窗及表单，调用门面和内存预览，仅跳过模拟等待。
async function openImport(t, path, overrides = {}) {
  const ui = createUi(undefined, { invoke: () => assert.fail("预览不应调用原生命令") });
  ui.window.setTimeout = queueMicrotask;
  const { tauriClient: api } = ui.read("api/tauriClient");
  const modal = ui.mount(ui.read("components/ImportGameModal").ImportGameModal);
  t.after(modal.unmount);
  const calls = { busy: [], stages: [], relays: [], finalized: [], cancelled: [], closes: 0 };
  const props = {
    source: { generation: 1, path }, vaultPath: "C:\\测试库",
    defaultGpuMode: "softwareOnly", recommendedGpuMode: "softwareOnly",
    onNotify() {}, onClose() { calls.closes++; },
    onOperationBusy: busy => calls.busy.push(busy),
    onScanFolder: api.scanFolderCandidates,
    onStageIsolatedImport(req) { calls.stages.push(req); return api.stageIsolatedImport(req); },
    onContinueIsolatedImport(req) { calls.relays.push(req); return api.continueIsolatedImport(req); },
    onCancelIsolatedImport(id) { calls.cancelled.push(id); return api.cancelIsolatedImport(id); },
    onFinalizeIsolatedImport(req) { calls.finalized.push(req); return api.finalizeIsolatedImport(req); },
    ...overrides,
  };
  const render = () => modal.render(props);
  const fields = name => nodes(render(), node => node.props.name === name).map(node => node.props);
  const field = name => fields(name)[0];
  const change = (name, value) => field(name).onChange({ target: { value } });
  const click = label => button(render(), label).props.onClick();
  const submit = label => {
    const [form] = nodes(render(), node => node.type === "form" && button(node, label));
    assert.ok(form, "未找到操作表单 " + label);
    return form.props.onSubmit({ preventDefault() {} });
  };
  render();
  await flush();
  return { ui, api, calls, render, fields, field, change, click, submit };
}

test("TAR 单卷和数字卷走隔离导入，预览标题去掉完整归档后缀", async t => {
  for (const path of ["C:\\测试\\示例.tar", "C:\\测试\\示例.TAR.001"]) {
    const { render, field, submit, calls } = await openImport(t, path);
    assert.match(textOf(render()), /\.tar/);
    await submit(stage);
    assert.equal(calls.stages[0].sourcePath, path);
    assert.equal(field("title").value, "示例");
  }
});

test("纯套娃自动引导，密码错误保留所选项，改密码后逐层接力并沿用原包标题", async t => {
  const path = "C:\\测试\\套娃.7z";
  const { render, fields, field, change, click, submit, calls } = await openImport(t, path);
  change("archivePassword", "外层密码");
  await submit(stage);
  assert.equal(calls.stages[0].password, "外层密码");
  assert.match(textOf(render()), /检测到内层压缩包.*第 0\/5 层.*3 个分卷.*300.0 MB.*ISO.*改后缀伪装/);
  assert.equal(field("title"), undefined);
  assert.equal(button(render(), finalize), undefined);
  // 极深主程序伴随资源包时仍保留按需手动入库入口。
  click("手动指定主程序入库");
  assert.ok(button(render(), finalize));
  click("隐藏手动入库表单");
  assert.equal(button(render(), finalize), undefined);
  assert.equal(field("archivePassword").value, "");
  const candidates = () => fields("relayCandidate").map(({ value, checked }) => [value, checked]);
  fields("relayCandidate")[1].onChange();
  const before = candidates();
  assert.deepEqual(before, [["内层\\第1层.7z.001", false], ["内层\\光盘.bak", true]]);
  change("archivePassword", "wrong");
  click("显示解压密码");
  assert.equal(field("archivePassword").type, "text");
  await submit(extract);
  assert.match(textOf(render()), /本层密码错误/);
  assert.deepEqual(candidates(), before);
  assert.equal(field("archivePassword").value, "wrong");
  assert.equal(render().props.busy, false);
  change("archivePassword", " 第二层密码 ");
  await submit(extract);
  assert.doesNotMatch(textOf(render()), /密码错误/);
  assert.match(textOf(render()), /第 1\/5 层.*2 个伴随文件/);
  assert.equal(button(render(), expand).props["aria-expanded"], true);
  assert.ok(button(render(), install));
  assert.ok(button(render(), finalize));
  change("installerArgs", "/S");
  fields("relayCandidate").find(item => item.value === "免安装.zip").onChange();
  assert.equal(field("archivePassword").type, "password");
  assert.equal(field("archivePassword").value, "");
  change("archivePassword", "第三层密码");
  await submit(extract);
  const { stagingId } = calls.relays[0];
  const archive = { stagingId, relativePath: "内层\\光盘.bak", actionKind: "extractArchive" };
  assert.deepEqual(calls.relays, [
    { ...archive, password: "wrong" }, { ...archive, password: " 第二层密码 " },
    { ...archive, relativePath: "免安装.zip", password: "第三层密码" },
  ]);
  assert.match(textOf(render()), /第 2\/5 层/);
  assert.ok(textOf(render()).includes(path));
  assert.equal(field("title").value, "套娃");
  assert.equal(field("deleteOriginalSource").checked, false);
  await submit(finalize);
  assert.equal(calls.finalized[0].stagingId, stagingId);
  assert.match(calls.finalized[0].exeRelativePath, /\.exe$/);
  assert.equal(calls.closes, 1);
});

test("视频种与图种只标记拼接伪装，按原路径接力后可直接入库", async t => {
  for (const [path, file] of [["视频种.zip", "预告片.mkv"], ["图种.zip", "封面.jpg"]]) {
    const { render, field, submit, calls } = await openImport(t, path);
    await submit(stage);
    const badges = nodes(render(), node => node.props.className === "gv-badge gv-warning");
    assert.deepEqual(badges.map(textOf), ["拼接伪装包"]);
    assert.match(textOf(render()), /7Z.*拼接伪装包/);
    assert.equal(field("relayCandidate").value, file);
    await submit(extract);
    const [{ stagingId }] = calls.relays;
    assert.deepEqual(calls.relays, [{ stagingId, relativePath: file, actionKind: "extractArchive", password: null }]);
    assert.match(field("exeRelativePath").value, /\.exe$/);
    assert.ok(button(render(), finalize));
    assert.equal(button(render(), extract), undefined);
  }
});

test("顶层未知 WIM 不能直接进入暂存文件兜底列表", async t => {
  const { render, submit, field, calls } = await openImport(t, "未知.WIM");
  await submit(stage);
  assert.match(textOf(render()), /不支持的导入文件格式/);
  assert.equal(field("relayCandidate"), undefined);
  assert.equal(button(render(), extract), undefined);
  assert.equal(calls.stages.length, 1);
});

test("零主程序自动展开手动拆包，错密保留现场，切换文件清空密码和错误后可接力入库", async t => {
  const path = "C:\\测试\\兜底.zip";
  const { render, fields, field, change, click, submit, calls } = await openImport(t, path);
  change("archivePassword", "外层密码");
  await submit(stage);
  assert.match(textOf(render()), /当前第 0\/5 层.*未自动识别到主程序或常见压缩包.*断网沙盒中尝试拆包/);
  assert.match(textOf(render()), /payload\.wim.*手动尝试拆包.*256\.0 MB.*readme\.txt.*2\.0 KB/);
  const selection = () => fields("relayCandidate").map(({ value, checked }) => [value, checked]);
  assert.deepEqual(selection(), [["payload.wim", true], ["readme.txt", false]]);
  assert.equal(field("archivePassword").value, "");
  assert.equal(field("installerArgs"), undefined);
  assert.ok(button(render(), "放弃并重选"));
  assert.ok(button(render(), "取消"));
  assert.equal(button(render(), finalize), undefined);
  click("手动指定主程序入库");
  assert.equal(field("exeRelativePath").value, "");
  assert.ok(button(render(), finalize));
  click("隐藏手动入库表单");

  fields("relayCandidate")[1].onChange();
  change("archivePassword", "wrong");
  click("显示解压密码");
  assert.equal(field("archivePassword").type, "text");
  click("隐藏解压密码");
  assert.equal(field("archivePassword").type, "password");
  const pending = submit(extract);
  assert.equal(nodes(render(), node => node.type === "progress").length, 1);
  assert.equal(button(render(), "取消").props.disabled, true);
  await pending;
  assert.match(textOf(render()), /本层密码错误/);
  assert.deepEqual(selection(), [["payload.wim", false], ["readme.txt", true]]);
  assert.equal(field("archivePassword").value, "wrong");
  assert.equal(button(render(), finalize), undefined);
  click("显示解压密码");
  fields("relayCandidate")[0].onChange();
  assert.equal(field("archivePassword").value, "");
  assert.equal(field("archivePassword").type, "password");
  assert.doesNotMatch(textOf(render()), /本层密码错误/);
  change("archivePassword", " 本层密码 ");
  await submit(extract);
  const { stagingId } = calls.relays[0];
  assert.deepEqual(calls.relays, [
    { stagingId, relativePath: "readme.txt", actionKind: "extractArchive", password: "wrong" },
    { stagingId, relativePath: "payload.wim", actionKind: "extractArchive", password: " 本层密码 " },
  ]);
  assert.ok(textOf(render()).includes(path));
  assert.match(textOf(render()), /第 1\/5 层/);
  assert.equal(field("archivePassword"), undefined);
  assert.equal(field("relayCandidate"), undefined);
  assert.match(field("exeRelativePath").value, /\.exe$/);
  assert.equal(field("deleteOriginalSource").checked, false);
  await submit(finalize);
  assert.equal(calls.finalized[0].stagingId, stagingId);
  assert.equal(calls.closes, 1);
});

test("已有主程序或自动候选时忽略兜底文件，偏移为零的改后缀包不显示拼接徽标", async t => {
  const result = {
    stagingId: "stage-mixed", sourcePath: "混合.zip", sourceKind: "archive", suggestedTitle: "混合",
    exeCandidates: [], detectedRtp: null, stagingFiles: [{ relativePath: "payload.wim", sizeBytes: 1024 }],
  };
  const archive = {
    relativePath: "内层.bak", kind: "extractArchive", detectedFormat: "7z",
    disguisedExtension: true, embeddedOffset: 0, partCount: 1, sizeBytes: 256,
  };
  const { ui, render, submit, fields } = await openImport(t, result.sourcePath, {
    onStageIsolatedImport: async () => ({ ...result, nestedArchiveCandidates: [archive] }),
  });
  await submit(stage);
  assert.match(textOf(render()), /改后缀伪装/);
  assert.doesNotMatch(textOf(render()), /拼接伪装包|手动尝试拆包/);
  assert.deepEqual(fields("relayCandidate").map(item => item.value), [archive.relativePath]);
  const { describeImportRelay } = ui.read("components/import/ImportRelaySection");
  for (const extra of [{ exeCandidates: ["Game.exe"] }, { stagingFiles: [] }, { stagingFiles: undefined },
    { nestedInstallerCandidates: [{ kind: "runInstaller", relativePath: "setup.msi" }] }]) {
    assert.equal(describeImportRelay({ ...result, ...extra }).manualFallback, false);
  }
});

test("第 5 层即使只有兜底文件也只提供入库和取消，不提供拆包", async t => {
  const { render, submit, field, click, calls } = await openImport(t, "极深.zip", {
    onStageIsolatedImport: async ({ sourcePath }) => ({
      stagingId: "stage-limit", sourceKind: "archive", sourcePath, suggestedTitle: "极深",
      exeCandidates: [], detectedRtp: null, relayDepth: 5, maxRelayDepth: 5,
      stagingFiles: [{ relativePath: "payload.wim", sizeBytes: 1024 }],
    }),
  });
  await submit(stage);
  assert.match(textOf(render()), /已达连续隔离接力上限（5\/5 层）/);
  assert.equal(field("relayCandidate"), undefined);
  assert.equal(field("archivePassword"), undefined);
  assert.equal(button(render(), extract), undefined);
  assert.ok(button(render(), finalize));
  assert.equal(field("exeRelativePath").value, "");
  click("取消");
  await flush();
  assert.deepEqual(calls.cancelled, ["stage-limit"]);
});

test("普通游戏自带资源包时默认折叠，可直接入库也可主动展开解压", async t => {
  const direct = await openImport(t, "游戏.zip");
  await direct.submit(stage);
  assert.equal(button(direct.render(), expand).props["aria-expanded"], false);
  assert.equal(button(direct.render(), extract), undefined);
  await direct.submit(finalize);
  assert.equal(direct.calls.relays.length, 0);
  assert.equal(direct.calls.finalized.length, 1);

  const manual = await openImport(t, "游戏.zip");
  await manual.submit(stage);
  manual.click(expand);
  assert.ok(button(manual.render(), finalize));
  assert.equal(manual.field("relayCandidate").value, "data.zip");
  await manual.submit(extract);
  assert.equal(manual.calls.relays[0].password, null);
  assert.match(textOf(manual.render()), /第 1\/5 层/);
});

test("接力失败保留标签和封面，成功切层才清空", async t => {
  const manual = await openImport(t, "游戏.zip");
  await manual.submit(stage);
  manual.change("tags", "外层标签");
  manual.change("coverImagePath", "C:\\测试\\外层.png");
  manual.click(expand);
  manual.change("archivePassword", "wrong");
  await manual.submit(extract);
  assert.match(textOf(manual.render()), /本层密码错误/);
  assert.equal(manual.field("tags").value, "外层标签");
  assert.equal(manual.field("coverImagePath").value, "C:\\测试\\外层.png");
  manual.change("archivePassword", "");
  await manual.submit(extract);
  assert.match(textOf(manual.render()), /第 1\/5 层/);
  assert.equal(manual.field("tags").value, "");
  assert.equal(manual.field("coverImagePath").value, "");
});

test("光盘镜像中的安装器默认展开，参数独立，接力期间拦截重复提交、关闭和取消", async t => {
  const { ui, api, calls, render, field, change, click, submit } = await openImport(t, "光盘.ISO");
  change("archivePassword", "光盘密码");
  await submit(stage);
  assert.equal(field("installerArgs").value, "");
  const args = '/S /D="C:\\测试 游戏"';
  change("installerArgs", args);
  const before = render();
  const pending = submit(install);
  const busy = render();
  assert.equal(busy.props.busy, true);
  assert.equal(calls.busy.at(-1), true);
  assert.match(textOf(busy), /正在断网沙盒内运行安装向导/);
  assert.ok(nodes(busy, node => node.type === "progress").length);
  assert.ok(nodes(busy, node => node.type === "fieldset" && node.props.disabled).length >= 2);
  for (const label of ["取消", "放弃并重选", finalize]) {
    assert.equal(button(busy, label).props.disabled, true);
    button(busy, label).props.onClick?.();
  }
  for (const form of nodes(before, node => node.type === "form")) {
    void form.props.onSubmit({ preventDefault() {} });
  }
  before.props.onClose();
  const native = ui.mount(busy.type);
  const dialog = native.render(busy.props);
  assert.equal(dialog.props.closedby, "none");
  assert.equal(button(dialog, "关闭窗口").props.disabled, true);
  let prevented = false;
  dialog.props.onCancel({ preventDefault() { prevented = true; } });
  dialog.props.onPointerDown({});
  dialog.props.onPointerUp({});
  assert.ok(prevented);
  native.unmount();
  assert.equal(calls.closes, 0);
  assert.deepEqual(calls.cancelled, []);
  assert.deepEqual(calls.finalized, []);
  await pending;
  const { stagingId } = calls.relays[0];
  assert.deepEqual(calls.relays, [{ stagingId, relativePath: "安装\\setup.exe", actionKind: "runInstaller", installerArgs: args }]);
  assert.deepEqual(calls.busy, [true, false, true, false]);
  assert.match(textOf(render()), /安装向导已完成.*第 1\/5 层.*只尝试删除你选择的源文件/);
  click("取消");
  await flush();
  assert.deepEqual(calls.cancelled, [stagingId]);
  assert.equal(calls.closes, 1);
  await assert.rejects(api.continueIsolatedImport(calls.relays[0]), /未找到隔离导入暂存/);
});

test("五层上限同时阻止界面和预览继续接力，保留当前入库和取消清理入口", async t => {
  const { api, render, calls, submit, click } = await openImport(t, "上限.zip");
  await submit(stage);
  for (let i = 0; i < 5; ++i) await submit(extract);
  assert.match(textOf(render()), /已达连续隔离接力上限（5\/5 层）/);
  assert.equal(button(render(), extract), undefined);
  assert.equal(button(render(), expand), undefined);
  assert.ok(button(render(), finalize));
  assert.ok(nodes(render(), node => node.type === "select" && node.props.name === "exeRelativePath").length);
  assert.equal(calls.relays.length, 5);
  await assert.rejects(api.continueIsolatedImport(calls.relays[4]), /上限/);
  click("取消");
  await flush();
  assert.deepEqual(calls.cancelled, [calls.relays[0].stagingId]);
});

test("拖放和手输遇到非目录提示才引导改后缀拆包，数字后缀目录仍可正常入库", async t => {
  for (const [path, reason, manual] of [
    ["示例.mp4", "不是普通文件夹", false],
    ["示例.bak", "不是目录", true],
    ["示例.删", "不是文件夹", false],
  ]) {
    const { render, submit, calls, change } = await openImport(t, manual ? "" : path, {
      async onScanFolder(input) {
        assert.equal(input, path);
        throw new Error("所选路径" + reason);
      },
    });
    if (manual) {
      change("sourcePath", path);
      await submit("扫描目录");
    }
    assert.equal(nodes(render(), node => node.props.role === "alert").length, 0);
    assert.match(textOf(render()), /静态探测文件魔数/);
    assert.equal(calls.stages.length, 0);
    change("archivePassword", "外层");
    await submit(stage);
    assert.equal(calls.stages[0].sourcePath, path);
    assert.equal(calls.stages[0].password, "外层");
    assert.ok(button(render(), extract));
  }
  for (const path of ["Game.2026", "Game.02"]) {
    const { ui, render, field } = await openImport(t, path);
    const { classifyImportSourcePath } = ui.read("types/models");
    assert.equal(classifyImportSourcePath(path), "folder");
    assert.equal(classifyImportSourcePath("光盘.iso"), "archive");
    assert.equal(field("title").value, path);
    assert.equal(field("archivePassword"), undefined);
    assert.ok(button(render(), finalize));
  }
});

test("所有文件可选改后缀和无后缀单文件，手改路径或浏览文件夹退出强制拆包", async t => {
  const { api, render, change, field, click, submit, calls } = await openImport(t, "");
  for (const path of ["示例.mp4", "示例.bak", "示例.删", "无后缀"]) {
    api.pickFileDialog = async kind => {
      assert.equal(kind, "importPackage");
      return path;
    };
    click("选择压缩包或安装程序…");
    await flush();
    assert.equal(field("sourcePath").value, path);
    assert.ok(button(render(), stage));
    assert.match(textOf(render()), /魔数/);
    change("archivePassword", "临时密码");
    change("sourcePath", "Game.02");
    assert.equal(field("archivePassword"), undefined);
    assert.ok(button(render(), "扫描目录"));
  }
  click("选择压缩包或安装程序…");
  await flush();
  assert.equal(field("archivePassword").value, "");
  click("浏览文件夹…");
  await flush();
  assert.ok(button(render(), "扫描目录"));
  click("选择压缩包或安装程序…");
  await flush();
  await submit(stage);
  assert.equal(calls.stages[0].sourcePath, "无后缀");
  click("放弃并重选");
  await flush();
  assert.equal(calls.cancelled.length, 1);
  assert.ok(button(render(), stage));
});

test("过期扫描不能切换新路径，访问失败仍保留错误", async t => {
  let rejectScan;
  const { render, change, submit } = await openImport(t, "旧文件.bak", {
    onScanFolder: path => path === "旧文件.bak"
      ? new Promise((_, reject) => { rejectScan = reject; })
      : Promise.reject("文件夹路径不安全"),
  });
  change("sourcePath", "新目录");
  rejectScan("不是目录");
  await flush();
  await submit("扫描目录");
  assert.match(textOf(render()), /文件夹路径不安全/);
  assert.equal(button(render(), stage), undefined);
});

test("缺少接力字段的旧版暂存仍可入库，安装器路径比较兼容大小写与斜线", async t => {
  const legacy = {
    stagingId: "stage-old", sourceKind: "archive", sourcePath: "旧包.zip",
    suggestedTitle: "旧包", exeCandidates: ["安装/SETUP.EXE"], detectedRtp: null,
  };
  const { render, submit, ui } = await openImport(t, legacy.sourcePath, { onStageIsolatedImport: async () => legacy });
  await submit(stage);
  assert.ok(button(render(), finalize));
  assert.equal(button(render(), expand), undefined);
  const { describeImportRelay } = ui.read("components/import/ImportRelaySection");
  const relay = describeImportRelay({
    ...legacy, nestedInstallerCandidates: [{ kind: "runInstaller", relativePath: "安装\\setup.exe" }],
  });
  assert.deepEqual([relay.depth, relay.maxDepth, relay.defaultExpanded], [0, 5, true]);
});
