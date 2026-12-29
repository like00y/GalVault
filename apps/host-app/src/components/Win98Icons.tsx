import { useId, type ReactNode } from "react";

interface IconProps {
  className?: string;
  "aria-label"?: string;
}

// 在整数像素网格上叠放轮廓、底色和高光，图标默认由所在控件提供无障碍名称。
function pixelIcon(drawing: ReactNode, size: 16 | 32 = 16) {
  return function PixelIcon({ className, "aria-label": label }: IconProps) {
    return (
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${size} ${size}`}
        shapeRendering="crispEdges"
        className={className}
        role={label ? "img" : undefined}
        aria-label={label}
        aria-hidden={label ? undefined : true}
        focusable="false"
      >
        {drawing}
      </svg>
    );
  };
}

// 标题栏只留盒脊、蓝色封签、露出的银盘和左下角绿盾。
export const Win98BrandIcon = pixelIcon(
  <>
    <circle cx="10.5" cy="8" r="5.5" fill="#111b2a" />
    <circle cx="10.5" cy="8" r="4.5" fill="#a3b1c5" />
    <path fill="#fff" d="M10 3h2v1h2l-3 4 4 2-2 2h-3z" />
    <path fill="#83e4f6" d="M12 6l2-2 1 2-3 1z" />
    <path fill="#47536b" d="M10 6h2v1h1v2h-1v1h-2z" />
    <path fill="#fff" d="M10 7h2v2h-2z" />
    <path fill="#111b2a" d="M1 2l7-2 2 1v12l-7 2-2-1z" />
    <path fill="#96a5ba" d="M2 2l6-1 1 1-6 1v10H2z" />
    <path fill="#fff" d="M4 3l5-1v10l-5 1z" />
    <path fill="#224791" d="M4 4l5-1v2L4 6z" />
    <path fill="#adbcd1" d="M5 7h3v1H5zm3 1h1v4H8z" />
    <path fill="#00282b" d="M0 10l4-2 4 2v3l-4 3-4-3z" />
    <path fill="#00bf86" d="M1 10l3-1 3 1v3l-3 2-3-2z" />
    <path fill="#00775b" d="M4 9l3 1v3l-3 2z" />
    <path fill="white" d="M2 11h1l1 1 2-2v2l-2 2-2-2z" />
  </>,
);

const monitor = (
  <>
    <path d="M1 0h14v12h-4v2h2v2H3v-2h2v-2H1z" />
    <path fill="#c0c0c0" d="M2 1h12v10H2zm4 11h4v2H6zm-2 2h8v1H4z" />
    <path fill="white" d="M2 1h12v1H3v9H2z" />
    <path fill="#434343" d="M3 2h10v7H3zm3 10h4v1H6z" />
    <path fill="#007b80" d="M4 3h8v5H4z" />
    <path fill="#00ffff" d="M4 3h5v1H6v1H5v1H4z" />
    <path fill="#008000" d="M11 10h2v1h-2z" />
  </>
);
export const Win98MonitorIcon = pixelIcon(monitor);
export const Win98VaultIcon = pixelIcon(
  <>
    {monitor}
    <path d="M8 9h1V7h1V6h4v1h1v2h1v7H8z" />
    <path fill="white" d="M10 7h4v2h-1V8h-2v1h-1z" />
    <path fill="#ffc400" d="M9 10h6v5H9z" />
    <path fill="#ffff80" d="M9 10h6v1H9v4h1v-4H9z" />
    <path d="M11 11h2v2h-1v1h-1z" />
  </>,
);
export const Win98ShelfIcon = pixelIcon(
  <>
    <path d="M0 2h5v2h3l3-3 3 1-2 4h3v8h1v2H0z" />
    <path fill="#eb4634" d="M1 3h3v10H1z" />
    <path fill="#1484df" d="M5 5h3v8H5zm7 2h2v6h-2z" />
    <path fill="#00a668" d="M9 5l2-3 2 1-3 10H9z" />
    <path fill="#fff" d="M1 3h1v9H1zm1 2h2v2H2zm3 0h1v7H5zm1 2h2v2H6zm4-2h2v2h-2zm2 3h2v2h-2z" />
    <path fill="#cf9347" d="M0 13h15v2H0z" />
    <path fill="#ffdf95" d="M0 13h15v1H0z" />
  </>,
);
const folder = (
  <>
    <path d="M0 3h1V2h5v1h1v1h8v2h1v9H0z" />
    <path fill="#d39423" d="M1 3h5v2h8v1H5v1H1z" />
    <path fill="#ffda55" d="M1 8h4V7h10v7H1z" />
    <path fill="#ffffad" d="M1 3h4v1H2v3H1zm0 5h4V7h10v1H5v1H2v5H1z" />
  </>
);
export const Win98RuntimeFolderIcon = pixelIcon(
  <>
    {folder}
    <path d="M7 9h2V8h2V7h1v1h2v1h2v6h-3v1H9v-1H7z" />
    <path fill="#1a5dc4" d="M8 10h7v4h-2v1h-3v-1H8z" />
    <path fill="#80dfff" d="M8 10h2V9h3v1h2v1h-3v1h-2v-1H8z" />
    <path fill="navy" d="M12 12h2v-1h1v3h-2v1h-1z" />
  </>,
);
const shield = <path d="M7 0h2v1h3v1h3v7h-1v2h-1v1h-1v1h-1v1H9v2H7v-2H5v-1H4v-1H3v-1H2V9H1V2h3V1h3z" />;
const enamel = "M7 1h2v1h3v1h2v6h-1v2h-1v1h-2v1H9v1H7v-1H6v-1H4v-1H3V9H2V3h2V2h3z";
const rim = <path fill="white" d="M2 3h2V2h3v1H5v1H3v5H2z" />;
export const Win98ShieldIcon = pixelIcon(
  <>
    {shield}
    <path fill="#0c64be" d={enamel} />
    <path fill="#16ab88" d="M8 1v13H7v-1H6v-1H4v-1H3V9H2V3h2V2h3V1z" />
    {rim}
    <path fill="white" d="M4 7h2v1h1V7h1V6h1V5h1V4h2v2h-1v1h-1v1H9v1H8v1H6V9H5V8H4z" />
  </>,
);
export const Win98AlertIcon = pixelIcon(
  <>
    {shield}
    <path fill="#d31b18" d={enamel} />
    {rim}
    <path fill="#fff69b" d="M7 3h2v6H7zm0 7h2v2H7z" />
  </>,
);
export const Win98WarningIcon = pixelIcon(
  <>
    <path d="M7 0h2l7 13v2H0v-2z" />
    <path fill="#ffd740" d="M8 1l7 13H1z" />
    <path fill="#fff9bc" d="M8 1v2L2 14H1z" />
    <path d="M7 5h2v5H7zm0 6h2v2H7z" />
  </>,
);
export const Win98CheckIcon = pixelIcon(
  <>
    <circle cx="8" cy="8" r="7.5" fill="#003d23" />
    <circle cx="8" cy="8" r="6.5" fill="#007532" />
    <circle cx="7" cy="7" r="5.5" fill="#00a548" />
    <path fill="#87f798" d="M2 7V5h1V4h1V3h2V2h3v1H6v1H4v2H3v1z" />
    <path fill="#003d23" d="M3 8h2l2 2 5-6h1v3l-6 6-4-4z" />
    <path fill="#fff" d="M3 7h2l2 2 5-5h1v2l-6 6-4-4z" />
  </>,
);
export const Win98EmptyCircleIcon = pixelIcon(
  <>
    <path fill="#808080" d="M6 1h4v2H6zM3 3h2v2H3zM1 6h2v4H1zm2 5h2v2H3zm3 2h4v2H6zm5-2h2v2h-2zm2-5h2v4h-2zm-2-3h2v2h-2z" />
    <path fill="#b0b5bb" d="M6 2h4v1H6zM2 6h1v4H2zm4 8h4v1H6zm8-8h1v4h-1z" />
  </>,
);
export const Win98TrashIcon = pixelIcon(
  <>
    <path fill="#182c40" d="M1 2h3V1h8v1h3v4h-1l-1 8-2 1H5l-2-1-1-8H1z" />
    <path fill="#9fb8cd" d="M2 3h12v2H2zm1 2h10l-1 8-2 1H5l-1-1z" />
    <path fill="#eefaff" d="M2 3h2V2h8v1h2v1H2zm1 2h6v9H6l-2-2z" />
    <path fill="#526d88" d="M4 3h8v1H4zM2 5h12v1H2zm2 2h1l1 5H5zm3 0h1v6H7zm3 0h1l-1 6H9zm2 0h1l-1 5h-1z" />
    <path fill="#fff" d="M4 4h8v1H4zm1 2h6v1H5z" />
  </>,
);
export const Win98SettingsIcon = pixelIcon(
  <>
    <path d="M6 0h4v2h2V1h2v1h1v2h-1v2h2v4h-2v2h1v2h-1v1h-2v-1h-2v2H6v-2H4v1H2v-1H1v-2h1v-2H0V6h2V4H1V2h1V1h2v1h2z" />
    <path fill="#8895a5" d="M7 1h2v2h3V2h2v2h-1v3h2v2h-2v3h1v2h-2v-1H9v2H7v-2H4v1H2v-2h1V9H1V7h2V4H2V2h2v1h3z" />
    <path fill="white" d="M2 2h2v1H2zm5-1h2v1H8v2H5v1H4v3H1V7h2V4h1V3h3zm2 10h2V9h1v2h-1v1H9z" />
    <path d="M6 5h4v1h1v4h-1v1H6v-1H5V6h1z" />
    <path fill="#b5e5ff" d="M6 6h4v4H6z" />
  </>,
);

export const Win98ImportIcon = pixelIcon(
  <>
    {folder}
    <path d="M9 0h5v5h2v2h-1v1h-1v1h-1v1h-1v1h-1v-1h-1V9H9V8H8V7H7V5h2z" />
    <path fill="#008000" d="M10 1h3v5h2l-3 4-4-4h2z" />
    <path fill="#80ff80" d="M10 1h1v6H9V6h1z" />
  </>,
);
export const Win98PlayIcon = pixelIcon(
  <>
    <path d="M2 1h2l11 6v2L4 15H2z" />
    <path fill="#009400" d="M3 2l11 6-11 6z" />
    <path fill="#75ff65" d="M3 2l10 6-9-4v9H3z" />
  </>,
);
export const Win98StopIcon = pixelIcon(
  <>
    <path d="M2 2h12v12H2z" />
    <path fill="#c00" d="M3 3h10v10H3z" />
    <path fill="red" d="M4 4h8v8H4z" />
    <path fill="#ff9c89" d="M3 3h10v1H4v9H3z" />
  </>,
);
export const Win98PropsIcon = pixelIcon(
  <>
    <path d="M2 0h9l3 3v13H2z" />
    <path fill="white" d="M3 1h7v3h3v11H3z" />
    <path fill="#818181" d="M4 5h8v1H4zm0 3h8v1H4zm0 3h5v1H4z" />
    <path d="M5 14v-3l9-9 2 2v1l-9 9z" />
    <path fill="#ffd040" d="M6 13v-2l8-8 1 1-8 9z" />
  </>,
);
export const Win98BoxIcon = pixelIcon(
  <>
    <path d="M0 4l8-4 8 4v8l-8 4-8-4z" />
    <path fill="#ffe884" d="M2 4l6-3 6 3-6 3z" />
    <path fill="#d58c39" d="M1 5l6 3v7l-6-3z" />
    <path fill="#b1641e" d="M8 8l7-3v7l-7 3z" />
    <path fill="white" d="M4 3l2-1 7 4v3l-2 1V7zM2 9l3 1v2l-3-1z" />
  </>,
);
const tile = (
  <>
    <path d="M0 0h7v7H0z" />
    <path fill="#006bcf" d="M1 1h5v5H1z" />
    <path fill="#80deff" d="M1 1h5v1H2v4H1z" />
  </>
);
export const Win98GridIcon = pixelIcon(
  <>
    {tile}
    <g transform="translate(9 0)">{tile}</g>
    <g transform="translate(0 9)">{tile}</g>
    <g transform="translate(9 9)">{tile}</g>
  </>,
);
export const Win98ListIcon = pixelIcon(
  <>
    <path d="M0 1h16v14H0z" />
    <path fill="white" d="M1 2h14v12H1z" />
    <path fill="#006bcf" d="M1 2h14v2H1zm1 3h2v2H2zm0 3h2v2H2zm0 3h2v2H2z" />
    <path d="M5 6h8v1H5zm0 3h7v1H5zm0 3h9v1H5z" />
  </>,
);

const lens = (
  <>
    <path d="M3 0h6v1h2v2h1v6h-1l5 5-2 2-5-5v1H3v-1H1V9H0V3h1V1h2z" />
    <path fill="#848484" d="M3 1h6v1h1v1h1v6h-1v1H9v1H3v-1H2V9H1V3h1V2h1zm7 10 1-1 4 4-1 1z" />
    <path fill="#a5e9ff" d="M4 2h4v1h1v1h1v4H9v1H8v1H4V9H3V8H2V4h1V3h1z" />
    <path fill="white" d="M4 3h3v1H5v1H4v2H3V4h1z" />
  </>
);
export const Win98SearchIcon = pixelIcon(lens);
export const Win98ScanIcon = pixelIcon(
  <>
    {lens}
    <path fill="#006430" d="M2 6h2v1h1V6h1V5h1V4h2v2H8v1H7v1H6v1H4V8H3V7H2z" />
  </>,
);
export const Win98FilterIcon = pixelIcon(
  <>
    <path d="M0 1h16v3l-6 6v5H6v-5L0 4z" />
    <path fill="#3084cf" d="M1 3h14L9 9v5H7V9z" />
    <path fill="#88e1ff" d="M1 2h14v1H1zm2 2h2l3 4v5H7V9z" />
  </>,
);
export const Win98StarIcon = pixelIcon(
  <>
    <path d="M8 0l3 5h5l-4 5 1 6-5-3-5 3 1-6-4-5h5z" />
    <path fill="#e49300" d="M8 2l2 4h4l-3 4 1 4-4-2-4 2 1-4-3-4h4z" />
    <path fill="#ffdf27" d="M8 2l2 4h4l-4 3-6 5 1-4-3-4h4z" />
    <path fill="#ffffbe" d="M3 6h4V4h1v3H3z" />
  </>,
);
export const Win98ShredIcon = pixelIcon(
  <>
    <path d="M2 7h2V4l2 2V0l5 4v3l2-2 2 5v3l-3 3H4l-3-3V9z" />
    <path fill="#e62600" d="M2 10l2-4 2 2 1-6 3 3v5l3-3 1 4v2l-3 2H5l-3-2z" />
    <path fill="#ffda00" d="M4 12l1-3 2 2 2-5v7l3-3v3l-2 2H6z" />
    <path fill="#fff" d="M7 15v-3l2 3z" />
  </>,
);
export const Win98RollbackIcon = pixelIcon(
  <>
    <path d="M0 7l6-6v3h6v1h2v2h2v5h-2v2H8v-2h3V9H6v3z" />
    <path fill="#1765bf" d="M1 7l4-4v2h7v1h1v1h1v1h1v4h-2v1h-2v-1h1V9h-1V8H5v2z" />
    <path fill="#73dcff" d="M2 7l3-3v1h7v1H4v1z" />
  </>,
);
export const Win98LeftIcon = pixelIcon(<path fill="currentColor" d="M4 8l7-6v12z" />);
export const Win98RightIcon = pixelIcon(<path fill="currentColor" d="M12 8L5 2v12z" />);
export const Win98SunIcon = pixelIcon(
  <>
    <path d="M7 0h2v3H7zm0 13h2v3H7zM0 7h3v2H0zm13 0h3v2h-3zM2 1l3 3-1 1-3-3zm12 0 1 1-3 3-1-1zM1 14l3-3 1 1-3 3zm13 1-3-3 1-1 3 3zM6 3h4v1h2v2h1v4h-1v2h-2v1H6v-1H4v-2H3V6h1V4h2z" />
    <path fill="#ffb300" d="M6 4h4v1h1v1h1v4h-1v1h-1v1H6v-1H5v-1H4V6h1V5h1z" />
    <path fill="#ff0" d="M6 4h3v1h1v4H9v1H5V6h1z" />
  </>,
);
export const Win98MoonIcon = pixelIcon(
  <>
    <path d="M7 0h3L8 3v4l2 2h3l3-2v5l-4 4H5l-4-4V5l3-4h3z" />
    <path fill="#fbdf7a" d="M7 1h1L7 3v5l3 2h4l1-1v2l-4 4H5l-3-4V5l3-3z" />
    <path fill="#fffad3" d="M3 5l4-4-3 5v5H3zm9-4h1v2h2v1h-2v2h-1V4h-2V3h2z" />
  </>,
);
export const Win98MinimizeIcon = pixelIcon(<path fill="currentColor" d="M3 11h7v2H3z" />);
export const Win98MaximizeIcon = pixelIcon(
  <path fill="currentColor" fillRule="evenodd" d="M3 3h10v10H3zm1 2v7h8V5z" />,
);
export const Win98RestoreIcon = pixelIcon(
  <path fill="currentColor" fillRule="evenodd" d="M5 2h9v8h-3v4H2V5h3zm1 2v1h5v4h2V4zM3 7v6h7V7z" />,
);
export const Win98CloseIcon = pixelIcon(
  <path fill="currentColor" d="M3 4h3l2 2 2-2h3L9 8l4 4h-3l-2-2-2 2H3l4-4z" />,
);

// 银盘沿对角线反光。每个实例独立引用银层，中心轴孔透出所在面板。
function DiscSurface() {
  const silver = useId();
  return (
    <>
      <defs>
        <linearGradient id={silver} x1="0" y1="1" x2="1" y2="0">
          <stop stopColor="#697b96" />
          <stop offset=".22" stopColor="#e2ecf9" />
          <stop offset=".42" stopColor="#94a2b7" />
          <stop offset=".6" stopColor="#eef5ff" />
          <stop offset=".82" stopColor="#8c9ab1" />
          <stop offset="1" stopColor="#e9f7ff" />
        </linearGradient>
      </defs>
      <circle cx="16" cy="16" r="9" fill="none" stroke="#263346" strokeWidth="12" />
      <circle cx="16" cy="16" r="9" fill="none" stroke="#f8fcff" strokeWidth="10" />
      <circle cx="16" cy="16" r="9" fill="none" stroke={`url(#${silver})`} strokeWidth="8" />
      <path fill="#e1edfa" d="M14 11 10 4Q16 1 21 4l-3 7zM14 21l-3 7q5 3 11 0l-4-7z" />
      <path fill="#fff" d="M15 11 12 3h6l-1 8zM15 21l-1 8h6l-3-8z" />
      <path fill="#98f5ff" d="M18 11l3-7 2 1-4 7zM14 21l-3 7-2-1 4-7z" />
      <path fill="#bdb0ec" d="M19 12l4-7 2 1zM13 20l-4 7-2-1z" />
      <path fill="#ffdfaa" d="M13 12 8 6l2-2zM19 20l5 6-2 2z" />
      <path fill="#fff" d="M3 13a13 13 0 0 1 9-10A16 16 0 0 0 3 13z" />
      <path fill="#657896" d="M29 18a13 13 0 0 1-9 11q7-4 9-11z" />
      <circle cx="16" cy="16" r="5" fill="none" stroke="#59667e" />
      <circle cx="16" cy="16" r="4" fill="none" stroke="#c1d6eb" />
      <circle cx="16" cy="16" r="3" fill="none" stroke="#354051" />
      <path fill="#fff" d="M11 16v-2h1v-1h1v-1h2v1h-1v1h-1v2zm6 3h2v-1h1v2h-3z" />
    </>
  );
}
export const Win98DiscLargeIcon = pixelIcon(<DiscSurface />, 32);

// 两种盾牌共用镀铬边框，左右两块珐琅沿中脊分色。
const shieldFrame = (
  <>
    <path fill="#0a1a2b" d="M15 1h2l6 3 7 1v10l-2 6-4 5-7 5h-2l-7-5-4-5-2-6V5l7-1z" />
    <path fill="#8195ad" d="M16 2l7 3 6 1v9l-2 6-4 4-7 5-7-5-4-5-2-5V6l6-1z" />
    <path fill="#fff" d="M16 2l7 3 6 1v1l-7-1-6-2-6 3-5 1v8l2 6-2-2-2-5V6l6-1z" />
    <path fill="#43556a" d="M16 4l6 2 6 1v8l-2 5-4 5-6 4-7-5-3-5-2-5V7l6-1z" />
  </>
);
const shieldLeft = "M16 5v22l-6-4-3-4-2-5V8l5-1z";
const shieldRight = "M16 5l6 2 5 1v6l-2 5-3 4-6 4z";
const shieldGlint = (
  <>
    <path fill="#fff" opacity=".32" d="M5 8l5-1 6-2 6 2 5 1v2l-10 2-8 3-3 2-1-3z" />
    <path fill="#fff" d="M6 9l5-1 4-2v1l-4 2-4 1v3H6z" />
    <path fill="#00132b" opacity=".3" d="M16 25l6-5 3-5 2-6v5l-2 5-3 4-6 4-6-4-3-4z" />
  </>
);
export const Win98ShieldLargeIcon = pixelIcon(
  <>
    {shieldFrame}
    <path fill="#00ae88" d={shieldLeft} />
    <path fill="#0764bd" d={shieldRight} />
    {shieldGlint}
    <path fill="#003755" d="m8 15 3-2 3 3 8-7 3 3-11 11z" />
    <path fill="white" d="m8 15 2-2 4 3 8-8 2 2-10 11z" />
    <path fill="#a9fff3" d="m14 20 10-10-10 11-6-6z" />
  </>, 32,
);
export const Win98AlertLargeIcon = pixelIcon(
  <>
    {shieldFrame}
    <path fill="#f43b21" d={shieldLeft} />
    <path fill="#bc0b13" d={shieldRight} />
    {shieldGlint}
    <path fill="#720414" d="M14 9h5v6l-1 4h-3zm1 11h4v4h-4z" />
    <path fill="#fff9bc" d="M13 8h6l-2 10h-2zm1 11h4v4h-4z" />
    <path fill="#fff" d="M13 8h5v1h-3v5h-1zm1 11h3v1h-2v2h-1z" />
  </>, 32,
);
export const Win98WarningLargeIcon = pixelIcon(
  <>
    <path d="M15 1h2l14 25v3H1v-3z" />
    <path fill="#a05e00" d="M15 3h2l13 23v2H2v-2z" />
    <path fill="#ffcf14" d="M16 3l13 23H3z" />
    <path fill="#ffff96" d="M16 3l1 2L5 25h23l1 1H3z" />
    <path d="M14 10h4v4l-1 5h-2l-1-5zm0 11h4v3h-4z" />
  </>, 32,
);

// 控制面板的大图标共用折角纸页和磁盘外框。
const page = (
  <>
    <path d="M4 1h17l7 7v23H4z" />
    <path fill="#fff" d="M5 2h15v7h7v21H5z" />
    <path fill="#aaa" d="M21 3l5 5h-5zM6 28h19V10h2v20H6z" />
  </>
);
export const Win98DllIcon = pixelIcon(
  <>
    {page}
    <path fill="navy" d="M7 4h3v1h1v5h-1v1H7zm6 0h1v6h2v1h-3zm4 0h1v6h2v1h-3z" />
    <path fill="white" d="M8 5h2v5H8z" />
    <g transform="translate(6 12)"><Win98SettingsIcon /></g>
    <g transform="translate(17 17) scale(.875)"><Win98SettingsIcon /></g>
  </>, 32,
);
export const Win98FontIcon = pixelIcon(
  <>
    {page}
    <path d="M7 9h15v5h-1l-1-3h-4v14h2v1h-8v-1h2V11H9l-1 3H7z" />
    <path fill="#154ab3" d="M15 15h15v5h-1l-1-3h-4v12h2v1h-8v-1h2V17h-3l-1 3h-1z" />
  </>, 32,
);
export const Win98MediaIcon = pixelIcon(
  <>
    <path d="M1 3h30v26H1z" />
    <path fill="#888" d="M2 4h28v24H2z" />
    <path fill="white" d="M2 4h28v1H3v22H2zM4 6h3v3H4zm0 6h3v3H4zm0 6h3v3H4zm0 6h3v2H4zM25 6h3v3h-3zm0 6h3v3h-3zm0 6h3v3h-3zm0 6h3v2h-3z" />
    <path fill="navy" d="M8 5h16v22H8z" />
    <path fill="#64b3ff" d="M9 6h14v20H9z" />
    <g transform="translate(8 8)"><Win98PlayIcon /></g>
  </>, 32,
);
export const Win98GlobeIcon = pixelIcon(
  <>
    <circle cx="16" cy="16" r="15" />
    <circle cx="16" cy="16" r="14" fill="#1448a2" />
    <circle cx="14" cy="14" r="12" fill="#0087dc" />
    <path fill="#62be60" d="M4 9l5-5 7-2 2 3-4 3h-4v3l-3 1v3l6 3 3 1-2 4-3 1-1 4-2-3v-5l-2-2v-4H3zm17-5 4 1 3 4-4 1v3h-3v2h5v6h-3l-2 6h-3v-5l-2-2v-6l3-2V8z" />
    <path fill="none" stroke="#9af2ff" d="M2 16h28M6 8h20M6 24h20M16 2v28M16 2C5 5 5 27 16 30 27 27 27 5 16 2z" />
    <path fill="white" d="M6 8h2V6h3V5h3v2h-3v1H9v2H7v2H5v-2h1z" />
  </>, 32,
);
export const Win98AudioIcon = pixelIcon(
  <>
    <path d="M1 11h7l10-9v28L8 21H1z" />
    <path fill="#cf9218" d="M2 12h7l8-8v24l-8-8H2z" />
    <path fill="#ffd652" d="M2 12h6v7H2zm7 0 7-7v18l-7-5z" />
    <path fill="#ff9" d="M2 12h6v2H3v4H2zm7 0 7-7v3l-7 6z" />
    <path fill="none" stroke="#2078cb" strokeWidth="2" d="M20 12l2 2v4l-2 2m3-11 3 4v6l-3 4m3-17 4 6v8l-4 6" />
  </>, 32,
);
export const Win98ArchiveIcon = pixelIcon(
  <>
    {page}
    <path fill="navy" d="M10 2h8v18h-8z" />
    <path fill="#ffdc6e" d="M10 2h5v2h-5zm3 2h5v2h-5zm-3 2h5v2h-5zm3 2h5v2h-5zm-3 2h5v2h-5zm3 2h5v2h-5zm-3 2h5v2h-5z" />
    <path d="M9 17h10v6h-2v5h-6v-5H9z" />
    <path fill="#fab833" d="M10 18h8v4h-2v5h-4v-5h-2z" />
    <path fill="white" d="M11 18h6v1h-6zm2 6h2v2h-2z" />
  </>, 32,
);
export const Win98DotNetIcon = pixelIcon(
  <>
    <path d="M1 5h30v22H1z" />
    <path fill="#49379d" d="M2 6h28v20H2z" />
    <path fill="#b9a6ff" d="M2 6h28v1H3v19H2z" />
    <path fill="white" d="M4 18h2v2H4zm3-6h2l3 5v-5h2v8h-2l-3-5v5H7zm8 0h6v2h-4v1h3v2h-3v1h4v2h-6zm7 0h6v2h-2v6h-2v-6h-2z" />
  </>, 32,
);
const largeFolder = (
  <>
    <path fill="#2a1b07" d="M1 6l2-2h9l3 3h12v13l-3 8H1z" />
    <path fill="#d08c23" d="M2 6l1-1h9l3 3h11v17H2z" />
    <path fill="#ffdc63" d="M2 6h10l2 2h11v1H4v14H2z" />
    <path fill="#ffffbb" d="M2 6h10v1H3v14H2z" />
    <path fill="#744512" d="M4 12h8l2-2h16l1 2-4 15-1 1H2v-4z" />
    <path fill="#e49a25" d="M5 13h8l2-2h15l-4 16H3z" />
    <path fill="#ffda58" d="M5 13h8l2-2h15l-5 15H3z" />
    <path fill="#ffea84" d="M5 13h8l2-2h15l-1 4-25 6z" />
    <path fill="#ffffcf" d="M5 13h8l2-2h15v1H15l-2 2H6L4 26H3z" />
  </>
);
export const Win98FolderIcon = pixelIcon(largeFolder, 32);
export const Win98RuntimeFolderLargeIcon = pixelIcon(
  <>
    {largeFolder}
    <path fill="#ae6f14" d="M13 20l9-4 5 2-3 9H13z" />
    <path fill="#00163f" d="M15 18l8-4 8 4v10l-8 4-8-4z" />
    <path fill="#68ceff" d="M16 19l7-4 7 4-7 3z" />
    <path fill="#1676dd" d="M16 20l7 3v8l-7-4z" />
    <path fill="#0039a6" d="M23 23l7-3v7l-7 4z" />
    <path fill="#d3faff" d="M16 18l7-3 5 2-5-1-5 3 5 2 6-2-6 4-7-4z" />
    <path fill="#51baff" d="M16 20l1 1v5l5 3v1l-6-3zm6 3h1v6h-1z" />
    <path fill="#092577" d="M24 29l5-3v-5l1-1v7l-6 3z" />
  </>, 32,
);
export const Win98VaultLargeIcon = pixelIcon(
  <>
    <path d="M1 3l2-2h22l3 3v17l-3 2h-6v3l3 1v3H4v-3l3-1v-3H3l-2-2z" />
    <path fill="#8e9298" d="M2 3l1-1h22l2 2v16l-2 2H3l-1-1zm6 20h10v4H8zM5 27h16v2H5z" />
    <path fill="#d5d4ca" d="M2 3h22v18H2zm7 21h5v3H9zM5 27h14v1H5z" />
    <path fill="#fff" d="M3 2h22v1H3v17H2V3h1zm2 25h10v1H5z" />
    <path fill="#53575d" d="M4 4h19v14H4zm1 15h6v1H5zm20-13h2v1h-2zm0 2h2v1h-2zm0 2h2v1h-2z" />
    <path fill="#fff" d="M4 18h19V5h-1v12H4z" />
    <path fill="#001d2e" d="M5 5h17v12H5z" />
    <path fill="#007e83" d="M6 6h15v10H6z" />
    <path fill="#00b6bb" d="M6 6h14L6 15z" />
    <path fill="#89fbff" d="M7 7h8l-3 1H9v1H8v2H7z" />
    <path fill="#30230b" fillRule="evenodd" d="M15 19h2v-4l3-4h6l3 4v4h2v12H15zm6 0h4v-4h-4z" />
    <path fill="#c1cedd" d="M18 19v-4l3-3h4l3 3v4h-2v-4l-1-1h-4l-1 1v4z" />
    <path fill="#fff" d="M18 19v-4l3-3h4v1h-4l-2 2v4z" />
    <path fill="#bc6f02" d="M16 20h14v10H16z" />
    <path fill="#ffbe0d" d="M16 20h12v9H16z" />
    <path fill="#ffe662" d="M17 21h10l-10 6z" />
    <path fill="#ffffba" d="M16 20h12v1H17v8h-1z" />
    <path d="M21 22h3v3h-1l1 3h-3l1-3h-1z" />
  </>, 32,
);
export const Win98SearchLargeIcon = pixelIcon(
  <>
    <path d="M16 21l5-5 10 10v2l-3 3h-2z" />
    <path fill="#9097a5" d="M17 21l4-4 4 4-4 4z" />
    <path fill="#393c52" d="M20 23l3-3 7 7-3 3z" />
    <path fill="#abb7ce" d="M22 22l1-1 6 6-1 1z" />
    <path fill="white" d="M19 21l2-2 1 1-2 2z" />
    <circle cx="12" cy="12" r="11.5" fill="#151d2b" />
    <circle cx="12" cy="12" r="10.5" fill="#788294" />
    <circle cx="11.5" cy="11.5" r="10" fill="#dce4eb" />
    <circle cx="12" cy="12" r="9" fill="#123f63" />
    <circle cx="12" cy="12" r="8" fill="#2378be" />
    <circle cx="11" cy="11" r="7" fill="#52bafb" />
    <path fill="#a5edff" d="M5 9l4-4h6l3 3-6 1-6 6-1-1zM11 18l6-4-2 3z" />
    <path fill="#fff" d="M6 11V9l3-3h4v1h-3L7 10v1zM1 12l1-5 5-5 5-1-5 2-4 4zM8 12h2v2H8z" />
  </>, 32,
);
export const Win98BoxLargeIcon = pixelIcon(
  <>
    <path fill="#321c09" d="M1 8l15-7 15 7v16l-15 7-15-7z" />
    <path fill="#f5c477" d="M2 8l14-6 14 6-14 7z" />
    <path fill="#d99143" d="M2 9l14 7v14L2 23z" />
    <path fill="#9f5422" d="M16 16l14-7v14l-14 7z" />
    <path fill="#b96b28" d="M16 16l14-7v3l-14 7z" />
    <path fill="#ffdf97" d="M2 8l14-6v1L4 8l12 6v2L2 9z" />
    <path fill="#6a3216" d="M2 22l13 6v1L2 23zm14 7 14-7v1l-14 7zM15 16h1v13h-1z" />
    <path fill="#ffe79f" d="M6 6l5-2 14 7v7l-5 2v-7z" />
    <path fill="#c79755" d="M20 14l5-3v7l-5 2z" />
    <path fill="#94562a" d="M8 5l15 7v6h-1v-6L7 6z" />
    <path fill="#fff7db" d="M4 14l7 3v6l-7-3z" />
    <path fill="#604735" d="M5 16l5 2v1l-5-2zm0 2 3 1v1l-3-1z" />
  </>, 32,
);
