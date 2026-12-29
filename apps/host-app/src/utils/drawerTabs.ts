export const DRAWER_TABS = [
  { id: "launch", label: "启动与隔离" },
  { id: "saves", label: "存档与安全" },
  { id: "archive", label: "档案与截图" },
] as const;

export type DrawerTabId = typeof DRAWER_TABS[number]["id"];

export function drawerTabForKey(current: DrawerTabId, key: string): DrawerTabId | null {
  const index = DRAWER_TABS.findIndex(({ id }) => id === current);
  const count = DRAWER_TABS.length;
  switch (key) {
    case "Home": return DRAWER_TABS[0].id;
    case "End": return DRAWER_TABS[count - 1].id;
    case "ArrowLeft": return DRAWER_TABS[(index + count - 1) % count].id;
    case "ArrowRight": return DRAWER_TABS[(index + 1) % count].id;
    default: return null;
  }
}
