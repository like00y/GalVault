import { useState } from "react";
import type { GameProfile, PlayStatus } from "../types/models";
import { countNotesCharacters, gameNotesEdit, MAX_GAME_NOTES_CHARS } from "../utils/drawerExtras";
import type { GameEdit } from "../utils/gameUpdates";
import { getPlayStatus, PLAY_STATUS_META } from "../utils/shelfFilter";
import { PlayStatusBadge } from "./PlayStatusBadge";

interface GameArchiveFieldsProps {
  game: GameProfile;
  captureRequest: () => () => boolean;
  onUpdateGame: (game: GameProfile, edit: GameEdit) => Promise<GameProfile>;
}

// 随详情抽屉按保险库和游戏重新挂载，未保存的内容只属于本次打开。
export function GameArchiveFields({ game, captureRequest, onUpdateGame }: GameArchiveFieldsProps) {
  const [draft, setDraft] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [pendingStatus, setPendingStatus] = useState<PlayStatus | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [notesFeedback, setNotesFeedback] = useState<{ error: boolean; message: string } | null>(null);
  const savedNotes = game.notes ?? "";
  const notes = draft ?? savedNotes;
  const count = countNotesCharacters(notes);
  const overLimit = count > MAX_GAME_NOTES_CHARS;
  const status = pendingStatus ?? getPlayStatus(game.playStatus);

  async function changeStatus(playStatus: PlayStatus) {
    if (pendingStatus) return;
    const isCurrent = captureRequest();
    setPendingStatus(playStatus);
    setStatusError(null);
    try {
      await onUpdateGame(game, () => ({ playStatus }));
    } catch (err) {
      if (isCurrent()) setStatusError(err instanceof Error ? err.message : String(err));
    } finally {
      if (isCurrent()) setPendingStatus(null);
    }
  }

  async function saveNotes(text: string) {
    if (saving || countNotesCharacters(text) > MAX_GAME_NOTES_CHARS) return;
    if (text === savedNotes) {
      setDraft(null);
      setNotesFeedback(null);
      return;
    }
    const isCurrent = captureRequest();
    setSaving(true);
    setNotesFeedback(null);
    try {
      const updated = await onUpdateGame(game, gameNotesEdit(game.gameId, text));
      if (!isCurrent()) return;
      setDraft(null);
      setNotesFeedback({ error: false, message: updated.notes ? "备忘已保存。" : "备忘已清空。" });
    } catch (err) {
      if (isCurrent()) setNotesFeedback({ error: true, message: err instanceof Error ? err.message : String(err) });
    } finally {
      if (isCurrent()) setSaving(false);
    }
  }

  return (
    <fieldset className="w98-groupbox">
      <legend>游玩进度与备忘</legend>
      <div className="space-y-1">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label className="inline-flex items-center gap-2 text-[var(--gv-text-secondary)]">
            游玩进度
            <select value={status} disabled={pendingStatus !== null}
              onChange={(event) => void changeStatus(event.target.value as PlayStatus)}
              className="gv-field">
              {Object.entries(PLAY_STATUS_META).map(([key, { label }]) => <option key={key} value={key}>{label}</option>)}
            </select>
          </label>
          <PlayStatusBadge status={status} />
        </div>
        {statusError && <p role="alert" className="gv-notice gv-alert">{statusError}</p>}
      </div>
      <form onSubmit={(event) => {
        event.preventDefault();
        void saveNotes(notes);
      }} className="space-y-2">
        <label className="grid gap-1 text-[var(--gv-text-secondary)]">
          <span>攻略备忘</span>
          <textarea rows={4} value={notes} readOnly={saving} aria-invalid={overLimit}
            onChange={(event) => { setDraft(event.target.value); setNotesFeedback(null); }}
            className="gv-field h-auto w-full resize-y py-2 leading-relaxed" />
        </label>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className={overLimit ? "text-[var(--gv-alert)]" : "text-[var(--gv-text-secondary)]"}>
            {count} / {MAX_GAME_NOTES_CHARS}{overLimit ? " · 超出字数上限" : ""}
          </span>
          <div className="flex gap-2">
            <button type="button" disabled={saving || (!notes && !savedNotes)}
              onClick={() => void saveNotes("")}
              className="gv-action">清空</button>
            <button type="submit" disabled={saving || overLimit || notes === savedNotes}
              className="w98-btn-default">
              {saving ? "正在保存…" : "保存备忘"}
            </button>
          </div>
        </div>
        {notesFeedback && <p role={notesFeedback.error ? "alert" : "status"} className={notesFeedback.error ? "gv-notice gv-alert" : "text-[var(--gv-text-secondary)]"}>{notesFeedback.message}</p>}
      </form>
    </fieldset>
  );
}
