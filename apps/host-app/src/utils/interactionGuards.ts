const INTERACTIVE_TARGET = [
  "input", "textarea", "select", "button", "a[href]", "label", "summary",
  '[contenteditable]:not([contenteditable="false"])',
  '[role~="button"]', '[role~="switch"]', '[role~="checkbox"]',
  '[role~="menuitem"]', '[role~="menuitemcheckbox"]', '[role~="menuitemradio"]',
  '[role~="tab"]', '[role~="textbox"]', '[role~="combobox"]', '[role~="option"]',
  '[role~="radio"]', '[role~="slider"]', '[role~="spinbutton"]', '[role~="link"]',
].join(", ");

function isConsumedKey(event: KeyboardEvent): boolean {
  return event.defaultPrevented || event.isComposing || event.keyCode === 229;
}

function interactiveTarget(event: KeyboardEvent) {
  const target = event.target as Element | null;
  return target?.closest?.(INTERACTIVE_TARGET);
}

export function shouldHandleShelfKey(event: KeyboardEvent, overlayOpen: boolean): boolean {
  if (overlayOpen || isConsumedKey(event)) return false;
  const control = interactiveTarget(event);
  const isArrow = event.key === "ArrowLeft" || event.key === "ArrowRight";
  return !control || (isArrow && control.hasAttribute("data-shelf-item"));
}

export function shouldHandleShelfItemKey(event: KeyboardEvent, item: Element): boolean {
  return !isConsumedKey(event) && !event.repeat && interactiveTarget(event) === item;
}

export function focusShelfGame(root: ParentNode, gameId: string) {
  const card = Array.from(root.querySelectorAll<HTMLElement>("[data-shelf-item]"))
    .find((item) => item.dataset.shelfItem === gameId);
  card?.focus();
}

export function createRequestSequence() {
  let latest = 0;
  return {
    advance: () => ++latest,
    current: () => latest,
    isCurrent: (generation: number) => generation === latest,
  };
}

/** 关闭、切换目标或重新打开后，旧请求一律失效。 */
export function createRequestScope() {
  const sequence = createRequestSequence();
  let currentKey: string | null = null;
  return {
    open(key: string) {
      const version = sequence.advance();
      currentKey = key;
      return () => {
        if (sequence.isCurrent(version)) {
          currentKey = null;
          sequence.advance();
        }
      };
    },
    capture(key: string) {
      const version = sequence.current();
      return () => currentKey === key && sequence.isCurrent(version);
    },
  };
}

export const createDrawerScope = createRequestScope;
