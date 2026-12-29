import { useState } from "react";
import type { GameProfile } from "../types/models";
import { computeGameBoxVisuals, resolveCoverImageUrl } from "../utils/coverArt";

interface BoxCoverArtworkProps {
  game: GameProfile;
  vaultPath: string;
  coverVersion?: number;
  variant: "stage" | "poster" | "mini";
}

/** 盘片与正面是同级平面，分别落在盒腔中线和盒盖上。图片未就绪时一直有纸封。 */
export function BoxCoverArtwork({ game, vaultPath, coverVersion, variant }: BoxCoverArtworkProps) {
  const coverUrl = resolveCoverImageUrl(game.coverImagePath, vaultPath, game.gameId, coverVersion);
  const { iconDataUrl } = computeGameBoxVisuals(game);
  const [loadedCover, setLoadedCover] = useState<string | null>(null);
  const [loadedIcon, setLoadedIcon] = useState<string | null>(null);
  const hasCover = coverUrl && loadedCover === coverUrl;
  const hasIcon = iconDataUrl && loadedIcon === iconDataUrl;
  const mini = variant === "mini";
  const loading = variant === "stage" ? "eager" : "lazy";

  return (
    <>
      {!mini && (
        <div className="gv-disc-tray" aria-hidden="true">
          <div className="gv-disc gv-disc-rotor">
            {hasCover && hasIcon ? (
              <span className="gv-disc-stamp">
                <img src={iconDataUrl} alt="" draggable={false} className="object-scale-down" />
                {game.serialCode}
              </span>
            ) : (
              <span className="gv-disc-print">{game.serialCode} · GALVAULT</span>
            )}
          </div>
        </div>
      )}

      <div className="gv-box-face-front" aria-hidden="true">
        <div className="gv-dvd-sleeve">
          <div className="gv-paper" hidden={Boolean(hasCover)}>
            {!mini && <div className="gv-paper-mark">PC DVD-ROM <span>GALVAULT</span></div>}
            <div className="gv-emblem">
              {!hasIcon && <div className="gv-disc" />}
              {iconDataUrl && (
                <div className="gv-icon-window" data-ready={Boolean(hasIcon)}>
                  <img
                    key={iconDataUrl}
                    src={iconDataUrl}
                    alt=""
                    loading={loading}
                    draggable={false}
                    className="size-full object-scale-down"
                    onLoad={({ currentTarget }) => {
                      // 单像素占位图没有可展示的原生图标。
                      if (currentTarget.naturalWidth > 1 && currentTarget.naturalHeight > 1) {
                        setLoadedIcon(iconDataUrl);
                      }
                    }}
                    onError={() => setLoadedIcon(null)}
                  />
                </div>
              )}
            </div>
            {!mini && (
              <div className="gv-paper-caption">
                <div className="font-mono">{game.serialCode}</div>
                <div className="line-clamp-2">{game.title}</div>
              </div>
            )}
          </div>

          {coverUrl && (
            <img
              key={coverUrl}
              src={coverUrl}
              alt=""
              loading={loading}
              decoding="async"
              draggable={false}
              className="absolute inset-0 size-full object-cover"
              style={{ opacity: hasCover ? 1 : 0 }}
              onLoad={() => setLoadedCover(coverUrl)}
              onError={() => setLoadedCover(null)}
            />
          )}
        </div>
        <div className="gv-dvd-plastic-wrap" />
      </div>
    </>
  );
}
