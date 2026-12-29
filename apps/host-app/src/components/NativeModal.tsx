import { useEffect, useId, useRef, type ReactNode } from "react";
import { Win98CloseIcon, Win98PropsIcon } from "./Win98Icons";

interface NativeModalProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  maxWidthClass?: string;
  /** 是否允许点击遮罩层关闭（表单有重要输入时可设为 false） */
  allowBackdropDismiss?: boolean;
  busy?: boolean;
  disableClose?: boolean;
  children: ReactNode;
}

/**
 * 原生 `<dialog>` 顶层模态组件（遵循 modern-web-guidance `dialog` 规范）：
 * - 使用 `showModal()` 激活浏览器原生顶层、焦点隔离、Esc 关闭与关闭后焦点归还；
 * - 绝不添加冗余 `role="dialog"` / `aria-modal` 或锁定 `body` overflow；
 * - 使用 `closedby` 属性并附带基于 `getBoundingClientRect` 的外部按压释放降级兜底。
 */
export function NativeModal({
  open,
  onClose,
  title,
  subtitle,
  maxWidthClass = "max-w-xl",
  allowBackdropDismiss = true,
  busy = false,
  disableClose = false,
  children,
}: NativeModalProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const pressedOutsideRef = useRef(false);
  const titleId = useId();
  const closeBlocked = busy || disableClose;
  const dismissOnBackdrop = allowBackdropDismiss && !closeBlocked;

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (open && !dialog.open) {
      dialog.showModal();
      // React 挂载时弹窗还不可见，进入顶层后再把焦点交给指定的安全操作。
      dialog.querySelector<HTMLElement>("[data-initial-focus]")?.focus();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    const handleClose = () => {
      dialog.returnValue = "";
      if (open && !dialog.open && !closeBlocked) onClose();
    };
    dialog.addEventListener("close", handleClose);
    return () => dialog.removeEventListener("close", handleClose);
  }, [closeBlocked, onClose, open]);

  // 旧版 WebView 仅在按下和松开均位于遮罩时关闭弹窗。
  const isOutsideFallback = (dialog: HTMLDialogElement, x: number, y: number) => {
    if (!dismissOnBackdrop || "closedBy" in HTMLDialogElement.prototype) return false;
    const rect = dialog.getBoundingClientRect();
    return x < rect.left || x > rect.right || y < rect.top || y > rect.bottom;
  };

  const closedByValue = closeBlocked ? "none" : dismissOnBackdrop ? "any" : "closerequest";

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      aria-describedby={subtitle ? `${titleId}-description` : undefined}
      aria-busy={busy}
      onCancel={(e) => {
        e.preventDefault();
        if (!closeBlocked) onClose();
      }}
      onPointerDown={(e) => {
        pressedOutsideRef.current = isOutsideFallback(e.currentTarget, e.clientX, e.clientY);
      }}
      onPointerUp={(e) => {
        const shouldClose = pressedOutsideRef.current && isOutsideFallback(e.currentTarget, e.clientX, e.clientY);
        pressedOutsideRef.current = false;
        if (shouldClose) onClose();
      }}
      onPointerCancel={() => { pressedOutsideRef.current = false; }}
      {...({ closedby: closedByValue } as Record<string, string>)}
      className={`gv-modal ${maxWidthClass}`}
    >
      <header className="w98-titlebar shrink-0">
        <Win98PropsIcon />
        <h1 id={titleId} className="min-w-0 flex-1 truncate" title={title}>{title}</h1>
        <button
          type="button"
          onClick={onClose}
          disabled={closeBlocked}
          title={busy ? "操作进行中，请等待完成后关闭" : disableClose ? "当前无法关闭窗口" : undefined}
          aria-label="关闭窗口"
          className="w98-win-btn"
        >
          <Win98CloseIcon />
        </button>
      </header>
      <div className="gv-modal-body">
        {subtitle && <p id={`${titleId}-description`} className="gv-modal-description">{subtitle}</p>}
        {children}
      </div>
    </dialog>
  );
}
