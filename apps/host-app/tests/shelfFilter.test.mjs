import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

async function loadLogic(path) {
  const { outputText } = ts.transpileModule(
    readFileSync(new URL(`../src/utils/${path}.ts`, import.meta.url), "utf8"),
    { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } },
  );
  return import("data:text/javascript," + encodeURIComponent(outputText));
}

const { filterShelfGames, sortShelfGames, getPlayStatus, PLAY_STATUS_META } = await loadLogic("shelfFilter");
const { canRecoverSession, describeSessionPhase, describeSandboxTask, isGameSession } = await loadLogic("sessionReader");
const { confirmedGameEdit } = await loadLogic("gameUpdates");

const date = (day) => `2026-12-${String(day).padStart(2, "0")}T00:00:00Z`;
const game = (gameId, changes = {}) => ({
  gameId,
  title: "Game",
  serialCode: "GV-123",
  exeRelativePath: "bin/Start.exe",
  tags: ["视觉小说"],
  isFavorite: false,
  playStatus: "unplayed",
  lastPlayedAt: null,
  totalPlaySeconds: 0,
  createdAt: date(1),
  ...changes,
});
const ids = (games) => games.map(({ gameId }) => gameId);

test("游玩进度与搜索、收藏、标签取交集，旧档案缺省为未开始", () => {
  const games = [
    game("legacy", { playStatus: undefined, title: "旧档案" }),
    game("playing", { playStatus: "playing", title: "夜行列车", isFavorite: true }),
    game("another-playing", { playStatus: "playing", title: "星轨列车", tags: ["科幻"] }),
    game("passed", { playStatus: "completed", title: "夜行列车 2" }),
    game("paused", { playStatus: "onHold" }),
  ];
  const filters = { searchQuery: "", onlyFavorites: false, selectedTag: null };
  assert.deepEqual(ids(filterShelfGames(games, { ...filters, playStatus: "all" })), ids(games));
  assert.deepEqual(ids(filterShelfGames(games, { ...filters, playStatus: "unplayed" })), ["legacy"]);
  assert.deepEqual(ids(filterShelfGames(games, { ...filters, playStatus: "onHold" })), ["paused"]);
  assert.deepEqual(ids(filterShelfGames(games, { ...filters, searchQuery: "夜行", playStatus: "completed" })), ["passed"]);
  for (const searchQuery of [" 夜行 ", " gv-123 ", " START.EXE ", "视觉小说"]) {
    assert.deepEqual(ids(filterShelfGames(games, {
      searchQuery, playStatus: "playing", onlyFavorites: true, selectedTag: "视觉小说",
    })), ["playing"]);
  }
  assert.deepEqual(filterShelfGames(games, { ...filters, playStatus: "onHold", searchQuery: "列车" }), []);
  assert.equal(PLAY_STATUS_META[getPlayStatus(null)].label, "未开始");
  assert.equal(PLAY_STATUS_META.onHold.label, "搁置");
});

test("最近游玩时间降序，缺失值垫底，同时间按入库时间再按标题", () => {
  const games = Object.freeze([
    game("null", { createdAt: date(9), title: "夜行 10" }),
    game("undefined", { lastPlayedAt: undefined, createdAt: date(9), title: "夜行 2" }),
    game("old", { lastPlayedAt: "1969-01-01T00:00:00Z" }),
    game("late-title", { lastPlayedAt: date(5), createdAt: date(3), title: "Game 10" }),
    game("early-created", { lastPlayedAt: date(5), title: "Game 1" }),
    game("early-title", { lastPlayedAt: "2026-12-05T08:00:00+08:00", createdAt: date(3), title: "Game 2" }),
    game("most-recent", { lastPlayedAt: date(6) }),
  ]);
  assert.deepEqual(ids(sortShelfGames(games, "lastPlayed")), [
    "most-recent", "early-title", "late-title", "early-created", "old", "undefined", "null",
  ]);
});

test("累计时长与入库时间排序使用各自的次级规则", () => {
  const games = [
    game("longest", { totalPlaySeconds: 120 }),
    game("early-title", { title: "Game 2", lastPlayedAt: date(3), totalPlaySeconds: 60 }),
    game("new-import", { title: "Game 10", lastPlayedAt: date(3), totalPlaySeconds: 60, createdAt: date(3) }),
    game("recent-play", { lastPlayedAt: date(4), totalPlaySeconds: 60, createdAt: date(2), title: "Game 2" }),
    game("later-title", { createdAt: date(2), title: "Game 12" }),
  ];
  assert.deepEqual(ids(sortShelfGames(games, "playTime")), [
    "longest", "recent-play", "early-title", "new-import", "later-title",
  ]);
  assert.deepEqual(ids(sortShelfGames(games, "createdAt")), [
    "new-import", "recent-play", "later-title", "longest", "early-title",
  ]);
});

test("中英文标题自然排序，等价标题与完全并列保留原始顺序", () => {
  const input = [
    game("zh10", { title: "星轨 10" }), game("en10", { title: "Game 10" }),
    game("zh2", { title: "星轨 2" }), game("case", { title: "game 2" }),
    game("en2", { title: "Game 2" }),
  ];
  const localeOrder = [...input].sort((a, b) =>
    a.title.localeCompare(b.title, "zh-CN", { numeric: true, sensitivity: "base" }));
  for (const sort of ["title", "createdAt", "lastPlayed", "playTime"]) {
    const actual = ids(sortShelfGames(input, sort));
    assert.deepEqual(actual, ids(localeOrder));
    assert.ok(actual.indexOf("zh2") < actual.indexOf("zh10"));
    assert.ok(actual.indexOf("case") < actual.indexOf("en2"));
    assert.ok(actual.indexOf("en2") < actual.indexOf("en10"));
  }
  assert.deepEqual(ids(input), ["zh10", "en10", "zh2", "case", "en2"]);
});

test("patchGame 使用补丁文案，进入待回收阶段后开放重试", () => {
  const patch = { gameId: "game", taskKind: "patchGame" };
  assert.equal(describeSandboxTask(patch), "隔离打补丁");
  assert.equal(isGameSession(patch), false);
  for (const [phase, label, recoverable] of [
    ["starting", "正在准备隔离补丁", false],
    ["running", "隔离打补丁中", false],
    ["stopping", "正在回收补丁沙盒", false],
    ["stopUnconfirmed", "补丁沙盒待回收", true],
  ]) {
    assert.equal(describeSessionPhase({ ...patch, phase }), label);
    assert.equal(canRecoverSession({ ...patch, phase }), recoverable);
  }
  assert.equal(isGameSession({ gameId: "game" }), true);
  assert.equal(isGameSession(null), false);
  assert.equal(canRecoverSession({ phase: "running" }), true);
  assert.equal(canRecoverSession({ phase: "stopping", taskKind: "game" }), false);
  assert.equal(describeSandboxTask({ taskKind: "isolatedImport" }), "隔离导入");
  assert.equal(describeSandboxTask({ taskKind: "runtimeExtraction" }), "运行库拆包");
});

test("档案写入回执保护已确认的进度和显式清空的备注", () => {
  const updated = game("id", { playStatus: "onHold", notes: null });
  assert.deepEqual(confirmedGameEdit(updated, {}), {});
  assert.deepEqual(confirmedGameEdit(updated, { playStatus: null }), {});
  assert.deepEqual(confirmedGameEdit(updated, { playStatus: "onHold", notes: null }), {
    playStatus: "onHold", notes: null,
  });
});
