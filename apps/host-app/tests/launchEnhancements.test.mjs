import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

function loadModule(path, imports = {}) {
  const { outputText } = ts.transpileModule(
    readFileSync(new URL(`../src/${path}.ts`, import.meta.url), "utf8"),
    { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } },
  );
  const exports = {};
  new Function("exports", "require", outputText)(exports, (name) => {
    assert.ok(Object.hasOwn(imports, name), `缺少模块替身：${name}`);
    return imports[name];
  });
  return exports;
}

const models = loadModule("types/models");
const startup = loadModule("utils/startupSettings");
const { applyEngineRecommendation } = loadModule("utils/importRecommendations", { "./startupSettings": startup });
const {
  auxiliaryExeCandidates, compareExeCandidates, parseMemoryQuota, resolveGameFolder,
  validateLaunchArgs, validateLocalSaveSubdirs, ELECTRON_WEBGL_RECOMMENDED_LAUNCH_ARGS,
  mergeRecommendedLaunchArgs, isSandboxWeakeningLaunchArg, hasSandboxWeakeningLaunchArg,
} = startup;
const { createLaunchFlow, decideLaunch } = loadModule("utils/launchFlow");
const { buildPatchRequest } = loadModule("utils/patchRequest", { "../types/models": models });
const { createGameUpdateQueue, guardGameStartupEdit, isGameStartupLocked } = loadModule("utils/gameUpdates");
const { createDrawerScope, createRequestSequence } = loadModule("utils/interactionGuards");

const detection = {
  engine: "rpgMakerLegacy",
  displayName: "RPG Maker",
  recommendedRuntimes: ["lavFilters", "rpgMakerVxAceRtp"],
  recommendLocaleEmulator: true,
  recommendedMemoryMb: 8192,
  recommendedRtp: "rpgMakerVxAce",
  hints: ["缺少标准素材时可选用 RTP。"],
  matchedSignals: ["Game.ini"],
};

test("引擎配方合并现有运行库、去重并同步转区与建议内存", () => {
  const original = {
    enabledRuntimeModules: ["openAlSoft", "lavFilters"], useLocaleEmulator: false, memoryInput: "4096",
    networkEnabled: false, launchArgs: ["--custom"],
  };
  const applied = applyEngineRecommendation(original, detection);
  assert.deepEqual(applied, {
    enabledRuntimeModules: ["openAlSoft", "lavFilters", "rpgMakerVxAceRtp", "localeEmulator"],
    useLocaleEmulator: true,
    memoryInput: "8192",
    networkEnabled: false, launchArgs: ["--custom"], skippedNoSandbox: false, truncatedByLimit: false,
  });
  assert.deepEqual(original.enabledRuntimeModules, ["openAlSoft", "lavFilters"]);
  assert.deepEqual(applyEngineRecommendation(applied, detection), applied);
  const alternate = applyEngineRecommendation(applied, {
    ...detection, recommendLocaleEmulator: false, recommendedMemoryMb: null,
  });
  assert.equal(alternate.useLocaleEmulator, false);
  assert.deepEqual(alternate.enabledRuntimeModules, applied.enabledRuntimeModules);
  assert.equal(alternate.memoryInput, "8192");
});

const webGL = ["--no-sandbox", "--in-process-gpu", "--use-gl=angle", "--use-angle=d3d11", "--ignore-gpu-blocklist"];

test("Electron 应用推荐保留显卡与联网开关，断网补五项，联网仅补四项", () => {
  assert.deepEqual(ELECTRON_WEBGL_RECOMMENDED_LAUNCH_ARGS, webGL);
  const electron = {
    ...detection, engine: "electron", recommendedRuntimes: [], recommendLocaleEmulator: false,
    recommendedRtp: null, recommendedLaunchArgs: webGL,
  };
  for (const networkEnabled of [false, true]) {
    const original = {
      enabledRuntimeModules: ["openAlSoft"], useLocaleEmulator: false, memoryInput: "",
      gpuMode: "softwareOnly", networkEnabled, launchArgs: ["--custom=a b"],
    };
    const result = applyEngineRecommendation(original, electron);
    assert.equal(result.gpuMode, "softwareOnly");
    assert.equal(result.networkEnabled, networkEnabled);
    assert.equal(result.skippedNoSandbox, networkEnabled);
    assert.equal(result.truncatedByLimit, false);
    assert.equal(result.memoryInput, "8192");
    assert.deepEqual(result.launchArgs, ["--custom=a b", ...webGL.slice(networkEnabled ? 1 : 0)]);
    assert.deepEqual(result.enabledRuntimeModules, original.enabledRuntimeModules);
    assert.deepEqual(original.launchArgs, ["--custom=a b"]);
    assert.deepEqual(applyEngineRecommendation(result, electron), result);
  }
});

test("仅识别两个完整开关名或赋值形式，联网跳过所有大小写变体，保留用户已有项", () => {
  const weak = ["--no-sandbox", "--NO-SANDBOX=0", "--No-Sandbox=", "--disable-gpu-sandbox", "--DISABLE-GPU-SANDBOX=true"];
  const other = ["--no-sandboxed", "--disable-gpu-sandbox-extra", "--foo=--no-sandbox", "prefix--no-sandbox", "--no-sandbox x"];
  for (const arg of weak) {
    assert.equal(isSandboxWeakeningLaunchArg(arg), true, arg);
    assert.equal(hasSandboxWeakeningLaunchArg(["--ok", arg]), true);
  }
  assert.equal(hasSandboxWeakeningLaunchArg(other), false);
  const existing = ["--NO-SANDBOX=true", "--use-gl=desktop", "--USE-ANGLE=custom"];
  const recommended = [...weak, ...webGL, "--use-gl=egl", "--in-process-gpu"];
  for (const networkEnabled of [false, true]) {
    const merged = mergeRecommendedLaunchArgs(existing, recommended, { networkEnabled });
    assert.deepEqual(merged.launchArgs, [
      ...existing, ...(networkEnabled ? [] : ["--disable-gpu-sandbox"]),
      "--in-process-gpu", "--use-angle=d3d11", "--ignore-gpu-blocklist",
    ]);
    assert.equal(merged.skippedNoSandbox, networkEnabled);
  }
});

test("推荐合并按 Unicode 字符计数，在首个越界项前停止，始终可通过提交校验", () => {
  const many = Array.from({ length: 31 }, (_, i) => "--a" + i);
  const long = Array(3).fill("🎮".repeat(512));
  for (const [before, added, expected] of [
    [many, webGL, [...many, webGL[0]]],
    [long, ["x".repeat(512), "y"], [...long, "x".repeat(512)]],
    [[], ["🎮".repeat(513), "--after"], []],
    [["--ok"], ["bad\u0000arg", "--after"], ["--ok"]],
    [[...many, "32", "33"], [], [...many, "32"]],
  ]) {
    const merged = mergeRecommendedLaunchArgs(before, added, { networkEnabled: false });
    assert.equal(merged.truncatedByLimit, true);
    assert.deepEqual(merged.launchArgs, expected);
    assert.doesNotThrow(() => validateLaunchArgs(merged.launchArgs));
  }
  assert.equal(mergeRecommendedLaunchArgs(long, ["x".repeat(512)], { networkEnabled: false }).truncatedByLimit, false);
});

test("同一参数内保留空格并按 Unicode 字符校验单项、总长、条数与控制字符", () => {
  assert.doesNotThrow(() => validateLaunchArgs(['--dir=C:\\Program Files\\My Game', ' 值 ', "", "🎮".repeat(512)]));
  assert.doesNotThrow(() => validateLaunchArgs(Array(4).fill("🎮".repeat(512))));
  assert.throws(() => validateLaunchArgs(Array(33).fill("x")), /32 项/);
  assert.throws(() => validateLaunchArgs(["🎮".repeat(513)]), /第 1 项.*512/);
  assert.throws(() => validateLaunchArgs([...Array(4).fill("x".repeat(512)), "x"]), /2048/);
  for (const bad of ["a\tb", "a\nb", "\u0000", "\u007f", "\u0085"]) {
    assert.throws(() => validateLaunchArgs(["ok", bad]), /第 2 项.*控制字符/);
  }
});

test("内存输入接受闭区间整数，系统默认序列化时保留显式 null", () => {
  assert.deepEqual(parseMemoryQuota("2048"), { memoryMb: 2048 });
  assert.deepEqual(parseMemoryQuota(" 65536 "), { memoryMb: 65536 });
  assert.equal(JSON.stringify({ policy: parseMemoryQuota("") }), '{"policy":{"memoryMb":null}}');
  for (const value of ["2047", "65537", "1.5", "4e3", "+4096", "0x1000", "NaN", "Infinity"]) {
    assert.throws(() => parseMemoryQuota(value), /2048 至 65536/);
  }
});

test("本体存档目录统一分隔符，拒绝重复、绝对路径、空组件、穿越及超限", () => {
  assert.deepEqual(validateLocalSaveSubdirs(["savedata", "save/slot", "Save Files", "slot..2"]), ["savedata", "save\\slot", "Save Files", "slot..2"]);
  assert.deepEqual(validateLocalSaveSubdirs([]), []);
  assert.throws(() => validateLocalSaveSubdirs(["save/slot", "Save\\SLOT"]), /已添加/);
  assert.throws(() => validateLocalSaveSubdirs(Array.from({ length: 9 }, (_, index) => `save${index}`)), /8 项/);
  for (const path of ["", " ", "../slot", ".", "/save", "\\save", "C:save", "C:\\save", "//host/share", "save//slot", "save/", "a:b", "save\u001f", "save.", "NUL.txt"]) {
    assert.throws(() => validateLocalSaveSubdirs([path]), /有效的相对子目录/, path);
  }
});

test("运行或正在启动时锁定新增策略字段，串行出队时复核并保留内存清空值", async () => {
  let active = null;
  let current = { gameId: "a", policy: { ...models.createDefaultSandboxPolicy(), memoryMb: 8192 } };
  const calls = [];
  const queue = createGameUpdateQueue(async (req) => {
    calls.push(req);
    return { ...current, policy: { ...current.policy, ...req.policy } };
  });
  const save = (policy) => queue("a", () => current, () => guardGameStartupEdit(
    { policy }, isGameStartupLocked("a", null, active),
  ), (updated) => { current = updated; });

  const waiting = save({ launchArgs: ["--debug"] });
  active = { gameId: "a", phase: "running" };
  await assert.rejects(waiting, /需关闭沙盒/);
  await assert.rejects(save({ memoryMb: null }), /需关闭沙盒/);
  await assert.rejects(save({ localSaveSubdirs: ["savedata"] }), /需关闭沙盒/);
  assert.throws(() => guardGameStartupEdit({ policy: { memoryMb: 4096 } }, isGameStartupLocked("a", "a", null)), /需关闭沙盒/);
  await save({ autoSnapshotOnExit: false });
  active = { gameId: "b", phase: "running" };
  await Promise.all([save(parseMemoryQuota("")), save({ launchArgs: ["--path=with spaces"] }), save({ localSaveSubdirs: ["savedata"] })]);
  assert.deepEqual(calls[1], { gameId: "a", policy: { memoryMb: null } });
  assert.equal(current.policy.memoryMb, null);
  assert.equal(current.policy.autoSnapshotOnExit, false);
  assert.deepEqual(current.policy.launchArgs, ["--path=with spaces"]);
  assert.deepEqual(current.policy.localSaveSubdirs, ["savedata"]);
});

const clean = { canLaunch: true, blockingIssues: [], warnings: [] };
const issue = { code: "runtimeMissing", title: "缺少运行库", detail: "请检查组件。", runtimeComponent: "lavFilters" };

test("联网危险参数预检只追加一次提醒，保留原生警告与阻断结论", () => {
  const policy = { networkMode: "enabled", launchArgs: [" --NO-SANDBOX=1 ", "--disable-gpu-sandbox"] };
  const report = { ...clean, warnings: [issue] };
  const warned = startup.withNetworkLaunchWarning(report, policy);
  assert.deepEqual(warned.warnings.map(item => item.code), [issue.code, "networkSandboxRisk"]);
  assert.match(warned.warnings[1].detail, /--no-sandbox.*--disable-gpu-sandbox.*断网隔离/);
  assert.equal(startup.withNetworkLaunchWarning(warned, policy), warned);
  assert.equal(decideLaunch(startup.withNetworkLaunchWarning({ ...clean, blockingIssues: [issue] }, policy)), "blocked");
  assert.equal(decideLaunch(startup.withNetworkLaunchWarning(clean, policy)), "confirm");
  assert.equal(startup.withNetworkLaunchWarning(clean, { ...policy, networkMode: "disabled" }), clean);
  assert.equal(startup.withNetworkLaunchWarning(clean, { ...policy, launchArgs: ["--no-sandbox-extra"] }), clean);
  assert.deepEqual(report.warnings, [issue]);
});

test("启动状态机只允许无提示直启或确认警告后继续，阻断报告不能继续", () => {
  const flow = createLaunchFlow(() => {});
  const target = { gameId: "a", overrideExeRelativePath: "Config.exe", fromDrawer: true };
  assert.equal(decideLaunch(clean), "launch");
  assert.equal(decideLaunch({ ...clean, canLaunch: false }), "blocked");
  assert.equal(decideLaunch({ ...clean, blockingIssues: [issue] }), "blocked");
  assert.equal(flow.begin(target), target);
  assert.equal(flow.begin({ ...target }), null);
  assert.equal(flow.start(target), false);
  assert.equal(flow.resolve(target, { ...clean, blockingIssues: [issue] }), "blocked");
  assert.equal(flow.start(target), false);
  flow.cancel();

  const next = flow.begin({ ...target });
  assert.equal(flow.resolve(next, { ...clean, warnings: [issue] }), "confirm");
  assert.equal(flow.start(next), true);
  assert.equal(flow.current().target.overrideExeRelativePath, "Config.exe");
  assert.equal(flow.start(next), false);
  flow.cancel();
  assert.equal(flow.current().phase, "launching");
  flow.finish(next);

  const defaults = flow.begin({ ...target, overrideExeRelativePath: null });
  assert.equal(flow.resolve(defaults, clean), "launch");
  assert.equal(flow.current().phase, "ready");
  assert.equal(flow.start(defaults), true);
});

test("取消或切库后，同一游戏的过期预检不会覆盖下一次启动", () => {
  const flow = createLaunchFlow(() => {});
  const options = { gameId: "a", overrideExeRelativePath: null, fromDrawer: false };
  const first = flow.begin({ ...options });
  flow.cancel();
  const second = flow.begin({ ...options });
  assert.equal(flow.resolve(first, clean), null);
  flow.finish(first);
  assert.equal(flow.current().target, second);
  assert.equal(flow.resolve(second, clean), "launch");
});

test("抽屉跨游戏来回与同游戏重扫均丢弃过期扫描", () => {
  const scope = createDrawerScope();
  const scans = createRequestSequence();
  const firstA = scope.open("a");
  const beginScan = () => {
    const inDrawer = scope.capture("a");
    const sequence = scans.advance();
    return () => inDrawer() && scans.isCurrent(sequence);
  };
  const oldScan = beginScan();
  const latestScan = beginScan();
  assert.equal(oldScan(), false);
  assert.equal(latestScan(), true);
  firstA();
  scope.open("b")();
  scope.open("a");
  assert.equal(latestScan(), false);
  assert.equal(beginScan()(), true);
});

test("换源、重扫与关闭都会使先前的引擎识别结果过期", () => {
  const scans = createRequestSequence();
  const initial = scans.advance();
  const rescan = scans.advance();
  assert.equal(scans.isCurrent(initial), false);
  assert.equal(scans.isCurrent(rescan), true);
  scans.advance();
  assert.equal(scans.isCurrent(rescan), false);
  const reopened = scans.advance();
  assert.equal(scans.isCurrent(initial), false);
  assert.equal(scans.isCurrent(reopened), true);
});

test("辅助程序从候选派生，忽略主程序的大小写和分隔符，补丁后可比较增减", () => {
  assert.equal(resolveGameFolder("C:\\Vault\\", { gameId: "a", storageMode: { kind: "managedInVault" } }), "C:\\Vault\\Games\\a");
  assert.equal(resolveGameFolder("C:\\Vault", { gameId: "a", storageMode: { kind: "externalReference", rootDir: "E:\\Game" } }), "E:\\Game");
  const before = ["bin\\Game.exe", "Other.exe"];
  const after = ["BIN/Game.EXE", "Config.exe", "Other.msi"];
  assert.deepEqual(auxiliaryExeCandidates([...after, "config.EXE"], before[0]), ["Config.exe"]);
  assert.deepEqual(compareExeCandidates(before, after.slice(0, 2)), { added: ["Config.exe"], removed: ["Other.exe"] });
});

test("补丁按源类型仅发送相关字段，保留密码和命令行原值，固定关闭转区", () => {
  for (const extension of ["zip", "7z", "rar", "7z.001", "z02", "r01", "7z.01", "7z.1000", "r1000", "01", "001", "0001", "12345"]) {
    const path = `E:\\补丁.${extension}`;
    assert.deepEqual(buildPatchRequest("a", ` "${path}" `, " secret ", "/ignored"), {
      gameId: "a", patchSourcePath: path, archivePassword: " secret ", useLocaleEmulator: false,
    });
  }
  for (const extension of ["EXE", "msi"]) {
    const path = `E:\\补丁.${extension}`;
    const args = ' /S INSTALLDIR="C:\\Program Files\\Game" ';
    assert.deepEqual(buildPatchRequest("a", path, "ignored", args), {
      gameId: "a", patchSourcePath: path, installerArgs: args, useLocaleEmulator: false,
    });
  }
  assert.equal(buildPatchRequest("a", "setup.exe", "", "  ").installerArgs, null);
  assert.equal(buildPatchRequest("a", "patch.zip", "", "").archivePassword, null);
  assert.throws(() => buildPatchRequest("a", "folder", "", ""), /请选择补丁/);
  for (const invalid of ["补丁.1", "补丁.01.txt", "目录\\.01", "补丁.０１"]) {
    assert.throws(() => buildPatchRequest("a", invalid, "", ""), /请选择补丁/);
  }
  assert.throws(() => buildPatchRequest("a", "bad\u0000.zip", "", ""), /路径不能包含控制字符/);
  assert.throws(() => buildPatchRequest("a", "patch.rar", 's"ecret', ""), /密码不能包含双引号/);
  assert.throws(() => buildPatchRequest("a", "setup.msi", "", "a\nb"), /安装器参数不能包含换行/);
});
